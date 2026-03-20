"""
Sliding window rate limiters for Verix API endpoints.

Two implementations with identical interfaces:

  SlidingWindowRateLimiter  — in-process memory (deque per key).
                               Correct for single-process deployments.
                               Under multiple workers each process has
                               independent state (effective limit ×workers).

  RedisRateLimiter          — Redis sorted-set sliding window.
                               Correct for multi-worker / multi-pod
                               deployments. Requires REDIS_URL to be set.
                               Fails open (allows the request) when Redis
                               is temporarily unreachable.

Factory: _create_limiter() returns the right implementation based on whether
REDIS_URL is set in config. All pre-built limiter singletons use this factory
so the switch is transparent — no router code changes needed.

SECURITY — X-Forwarded-For:
  Only trusted when the direct TCP client IP matches TRUSTED_PROXY_IPS.
  Empty TRUSTED_PROXY_IPS (default) → always use raw TCP address.

MEMORY — eviction (in-process limiter only):
  When a deque becomes empty after timestamp eviction, the dict entry is
  deleted to prevent unbounded growth under attacks from unique IPs.
  Redis keys expire automatically via TTL.
"""

import logging
import threading
import weakref
from collections import deque
from datetime import datetime, timezone
from functools import lru_cache

from fastapi import HTTPException, Request

logger = logging.getLogger("verix.rate_limit")


# ---------------------------------------------------------------------------
# Trusted proxy helper
# ---------------------------------------------------------------------------

@lru_cache(maxsize=1)
def _get_trusted_proxy_ips() -> frozenset:
    """
    Return the set of trusted reverse proxy IPs from config.
    Cached after the first call — settings are frozen at startup.
    """
    from api.config import settings
    raw = settings.TRUSTED_PROXY_IPS
    return frozenset(ip.strip() for ip in raw.split(",") if ip.strip())


def _client_ip(request: Request) -> str:
    """
    Return the real client IP, honouring X-Forwarded-For only when the
    direct TCP peer is a configured trusted proxy.
    """
    actual_ip = request.client.host if request.client else None
    trusted = _get_trusted_proxy_ips()
    if trusted and actual_ip in trusted:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return actual_ip or "unknown"


# ---------------------------------------------------------------------------
# 429 response helper
# ---------------------------------------------------------------------------

def _rate_limit_exceeded(max_requests: int, window_seconds: int) -> HTTPException:
    return HTTPException(
        status_code=429,
        detail={
            "error_code": "RATE_LIMIT_EXCEEDED",
            "message": f"Too many requests. Limit: {max_requests} per {window_seconds}s.",
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    )


# ---------------------------------------------------------------------------
# In-process sliding window limiter
# ---------------------------------------------------------------------------

class SlidingWindowRateLimiter:
    """
    Per-key sliding window rate limiter backed by in-process memory.

    _requests is a plain dict mapping key → deque of timestamps. Entries are
    deleted when the deque becomes empty after eviction (all requests fall
    outside the window), preventing unbounded memory growth under attacks from
    unique IPs.

    Note: the shared _lock serialises all access to _requests and its deques;
    no per-key lock is needed.
    """

    def __init__(self, max_requests: int, window_seconds: int):
        self._max = max_requests
        self._window = window_seconds
        self._lock = threading.Lock()
        self._requests: dict[str, deque] = {}

    def _apply(self, key: str) -> None:
        """Core sliding window check. Raises 429 on limit exceeded."""
        now = datetime.now(timezone.utc).timestamp()
        cutoff = now - self._window

        with self._lock:
            q = self._requests.get(key)

            if q is not None:
                while q and q[0] < cutoff:
                    q.popleft()
                if not q:
                    del self._requests[key]
                    q = None

            if q is not None and len(q) >= self._max:
                raise _rate_limit_exceeded(self._max, self._window)

            if key not in self._requests:
                self._requests[key] = deque()
            self._requests[key].append(now)

    def __call__(self, request: Request) -> None:
        """IP-based rate limiting — FastAPI dependency for public endpoints."""
        self._apply(_client_ip(request))

    def by_org(self, org_id: str) -> None:
        """
        Org-based rate limiting for authenticated endpoints.
        One org cannot exhaust another org's quota.
        Call directly inside the route handler after resolving the org:
            limiter.by_org(org.id)
        """
        self._apply(f"org:{org_id}")


# ---------------------------------------------------------------------------
# Redis sliding window limiter (distributed)
# ---------------------------------------------------------------------------

class RedisRateLimiter:
    """
    Per-key sliding window rate limiter backed by Redis sorted sets.

    Algorithm (atomic Lua script):
      1. Remove members with score < now - window  (prune old requests)
      2. Add current request timestamp as a new member
      3. Count total members
      4. If count > max_requests: remove the member we just added, raise 429
      5. Set key TTL = window + 1 to auto-clean idle keys

    Fails open (allows the request) when Redis is unreachable so a Redis
    outage does not take down the Verix API.

    Connection pooling: redis.from_url() returns a thread-safe connection
    pool; the module-level _redis_client caches it across calls.
    """

    # Lua script: atomic check-and-increment
    _LUA_SCRIPT = """
local key    = KEYS[1]
local now    = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
local max    = tonumber(ARGV[3])
local ttl    = tonumber(ARGV[4])
local member = ARGV[5]

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
redis.call('ZADD', key, now, member)
local count = redis.call('ZCARD', key)
redis.call('EXPIRE', key, ttl)

if count > max then
    redis.call('ZREM', key, member)
    return 1
end
return 0
"""

    def __init__(self, max_requests: int, window_seconds: int, prefix: str = "rl:verix"):
        self._max = max_requests
        self._window = window_seconds
        self._prefix = prefix
        self._script = None        # registered lazily after first Redis connection
        self._script_lock = threading.Lock()

    def _get_client(self):
        global _redis_client
        if _redis_client is None:
            with _redis_client_lock:
                if _redis_client is None:   # double-checked inside the lock
                    import redis as redis_lib
                    from api.config import settings
                    _redis_client = redis_lib.from_url(
                        settings.REDIS_URL,
                        decode_responses=True,
                        socket_timeout=1,       # fast fail — 1 second
                        socket_connect_timeout=1,
                        health_check_interval=30,
                    )
        return _redis_client

    def _get_script(self, client):
        """Register the Lua script once per client instance (sha1 cache)."""
        if self._script is None:
            with self._script_lock:
                if self._script is None:
                    self._script = client.register_script(self._LUA_SCRIPT)
        return self._script

    def _apply(self, key: str) -> None:
        import time
        import uuid as _uuid

        try:
            client = self._get_client()
            script = self._get_script(client)

            rkey = f"{self._prefix}:{key}"
            now = time.time()
            cutoff = now - self._window
            member = f"{now}:{_uuid.uuid4().hex}"   # unique member prevents collisions
            ttl = self._window + 1

            rejected = script(
                keys=[rkey],
                args=[now, cutoff, self._max, ttl, member],
            )
            if rejected:
                raise _rate_limit_exceeded(self._max, self._window)

        except HTTPException:
            raise
        except Exception as exc:
            # Fail open — a Redis outage must not block the entire API
            logger.warning(
                "Redis rate limiter unavailable for key %r: %s — allowing request",
                key, exc,
            )

    def __call__(self, request: Request) -> None:
        self._apply(_client_ip(request))

    def by_org(self, org_id: str) -> None:
        self._apply(f"org:{org_id}")


# Module-level Redis client — shared connection pool across all Redis limiters.
# Guarded by a threading.Lock to prevent a double-initialization race at startup:
# two concurrent requests arriving before the first _get_client() completes would
# both see _redis_client is None and create separate connection pools.
_redis_client = None
_redis_client_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

def _create_limiter(
    max_requests: int,
    window_seconds: int,
    prefix: str = "rl:verix",
) -> SlidingWindowRateLimiter | RedisRateLimiter:
    """
    Return the appropriate limiter implementation based on config.
    RedisRateLimiter when REDIS_URL is set; SlidingWindowRateLimiter otherwise.
    """
    try:
        from api.config import settings
        if settings.REDIS_URL:
            return RedisRateLimiter(max_requests, window_seconds, prefix=prefix)
    except ImportError as exc:
        # Only catch ImportError — a genuine settings failure (misconfiguration,
        # missing env var) should not be silently swallowed here.
        logger.warning(
            "REDIS_URL is set but required package is unavailable: %s — "
            "falling back to in-process rate limiting. Distributed rate "
            "limiting is NOT active.",
            exc,
        )
    return SlidingWindowRateLimiter(max_requests, window_seconds)


# ---------------------------------------------------------------------------
# Rate limit parameters — named constants so operators can see and tune all
# limits in one place without hunting through route handlers.
# Format: (max_requests, window_seconds)
# ---------------------------------------------------------------------------
_RL_ORG_CREATE        = (10,  600)   # 10 org registrations / IP / 10 min
_RL_API_KEY_CREATE    = (5,   60)    # 5 key creations / IP / min
_RL_AGENT_VERIFY      = (60,  60)    # 60 agent verify lookups / IP / min
_RL_FED_AGENT         = (120, 60)    # 120 federated agent fetches / IP / min
_RL_FED_MERKLE        = (30,  60)    # 30 Merkle root fetches / IP / min
_RL_AUTHORIZE_IP      = (100, 60)    # 100 authorize calls / IP / min
_RL_AUTHORIZE_ORG     = (60,  60)    # 60 authorize calls / org / min
_RL_LEDGER_START      = (120, 60)    # 120 ledger starts / org / min
_RL_LEDGER_COMPLETE   = (120, 60)    # 120 ledger completes / org / min
_RL_POLICY_CREATE     = (30,  60)    # 30 policy creates / org / min
_RL_POLICY_READ       = (120, 60)    # 120 policy list/delete ops / org / min
_RL_PEER_MANAGE       = (20,  60)    # 20 peer ops / IP / min
_RL_WELL_KNOWN        = (60,  60)    # 60 discovery requests / IP / min


# ---------------------------------------------------------------------------
# Pre-built limiter singletons
# ---------------------------------------------------------------------------

# Public IP-keyed limiters
org_create_limiter = _create_limiter(*_RL_ORG_CREATE, prefix="rl:verix:org_create")
api_key_create_limiter = _create_limiter(*_RL_API_KEY_CREATE, prefix="rl:verix:api_key_create")
agent_verify_limiter = _create_limiter(*_RL_AGENT_VERIFY, prefix="rl:verix:agent_verify")
federation_agent_limiter = _create_limiter(*_RL_FED_AGENT, prefix="rl:verix:fed_agent")
federation_merkle_limiter = _create_limiter(*_RL_FED_MERKLE, prefix="rl:verix:fed_merkle")
authorize_ip_limiter = _create_limiter(*_RL_AUTHORIZE_IP, prefix="rl:verix:authorize_ip")
well_known_limiter = _create_limiter(*_RL_WELL_KNOWN, prefix="rl:verix:well_known")
peer_manage_limiter = _create_limiter(*_RL_PEER_MANAGE, prefix="rl:verix:peer_manage")

# Per-org authenticated write endpoint limiters (keyed by org ID via .by_org())
authorize_org_limiter = _create_limiter(*_RL_AUTHORIZE_ORG, prefix="rl:verix:authorize")
ledger_start_org_limiter = _create_limiter(*_RL_LEDGER_START, prefix="rl:verix:ledger_start")
ledger_complete_org_limiter = _create_limiter(*_RL_LEDGER_COMPLETE, prefix="rl:verix:ledger_complete")
policy_create_limiter = _create_limiter(*_RL_POLICY_CREATE, prefix="rl:verix:policy_create")
policy_read_limiter = _create_limiter(*_RL_POLICY_READ, prefix="rl:verix:policy_read")
