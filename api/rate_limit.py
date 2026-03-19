"""
In-memory sliding window rate limiter for FastAPI endpoints.

SECURITY — X-Forwarded-For handling
-------------------------------------
X-Forwarded-For is ONLY trusted when the direct TCP client IP (request.client.host)
matches the TRUSTED_PROXY_IPS list in config. If TRUSTED_PROXY_IPS is empty (the
default), X-Forwarded-For is NEVER read — the raw TCP peer address is always used.
This prevents attackers from spoofing "X-Forwarded-For: 1.2.3.4" on every request
to cycle through fake IPs and bypass rate limits entirely.

Set TRUSTED_PROXY_IPS in your .env to the literal IPs of your reverse proxy:
    TRUSTED_PROXY_IPS=10.0.0.1,10.0.0.2

LIMITATION — multi-process deployments
-----------------------------------------
State is stored in process memory (a per-IP deque of timestamps). This is correct
for single-process deployments. Under multiple workers (--workers N, gunicorn) each
process has independent state, so the effective limit is max_requests × worker_count.

For multi-process / multi-host production deployments, replace with a Redis-backed
implementation. The __call__ signature is stable — drop-in replacement is possible.

MEMORY — IP eviction
---------------------
After all timestamps for an IP expire, the deque is removed from the dict to prevent
unbounded growth under distributed attacks from thousands of unique IPs.

Usage:
    from api.rate_limit import org_create_limiter
    @router.post("/organizations")
    def create_org(_rl: None = Depends(org_create_limiter), ...): ...
"""

import threading
from collections import deque
from datetime import datetime, timezone
from functools import lru_cache

from fastapi import HTTPException, Request


@lru_cache(maxsize=1)
def _get_trusted_proxy_ips() -> frozenset:
    """
    Return the set of trusted reverse proxy IPs from config.

    Cached after the first call (lru_cache). Settings are frozen at startup,
    so re-reading is unnecessary and would add overhead on every request.
    """
    from api.config import settings
    raw = settings.TRUSTED_PROXY_IPS
    return frozenset(ip.strip() for ip in raw.split(",") if ip.strip())


class SlidingWindowRateLimiter:
    """
    Per-IP sliding window rate limiter.

    Allows up to ``max_requests`` within any rolling ``window_seconds`` window.
    Callable as a FastAPI dependency — FastAPI injects ``Request`` automatically.
    """

    def __init__(self, max_requests: int, window_seconds: int):
        self._max = max_requests
        self._window = window_seconds
        self._lock = threading.Lock()
        self._requests: dict[str, deque] = {}   # plain dict — entries evicted when empty

    def _client_ip(self, request: Request) -> str:
        """
        Return the real client IP address.

        X-Forwarded-For is only read when the direct TCP peer matches a
        configured trusted proxy. An unconfigured or direct connection always
        returns the raw TCP address, which cannot be spoofed by the client.
        """
        actual_ip = request.client.host if request.client else None

        trusted = _get_trusted_proxy_ips()
        if trusted and actual_ip in trusted:
            forwarded = request.headers.get("X-Forwarded-For", "")
            if forwarded:
                return forwarded.split(",")[0].strip()

        return actual_ip or "unknown"

    def _apply(self, key: str) -> None:
        """
        Core sliding window check for the given key (an IP address or org ID).

        Raises 429 if the key has exceeded ``max_requests`` in the window.
        Called by both __call__ (IP-keyed) and by_org (org-keyed).
        """
        now = datetime.now(timezone.utc).timestamp()
        cutoff = now - self._window

        with self._lock:
            q = self._requests.get(key)

            if q is not None:
                # Evict timestamps outside the current window
                while q and q[0] < cutoff:
                    q.popleft()
                # If the deque is now empty, remove the entry entirely.
                # This prevents the dict from growing unboundedly.
                if not q:
                    del self._requests[key]
                    q = None

            if q is not None and len(q) >= self._max:
                raise HTTPException(
                    status_code=429,
                    detail={
                        "error_code": "RATE_LIMIT_EXCEEDED",
                        "message": (
                            f"Too many requests. "
                            f"Limit: {self._max} per {self._window}s."
                        ),
                        "timestamp": datetime.now(timezone.utc).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        ),
                    },
                )

            # Record this request (create deque on first hit for this key)
            if key not in self._requests:
                self._requests[key] = deque()
            self._requests[key].append(now)

    def __call__(self, request: Request) -> None:
        """IP-based rate limiting — FastAPI dependency entry point for public endpoints."""
        self._apply(self._client_ip(request))

    def by_org(self, org_id: str) -> None:
        """
        Org-based rate limiting for authenticated endpoints.

        Keyed by org ID rather than IP so that a multi-tenant deployment
        cannot have one org's traffic exhaust the quota for another org.
        Call directly inside the route handler after resolving the org:

            authorize_org_limiter.by_org(org.id)
        """
        self._apply(f"org:{org_id}")


# ---------------------------------------------------------------------------
# Pre-built limiters
# ---------------------------------------------------------------------------

# POST /organizations — 10 registrations per IP per 10 minutes
org_create_limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=600)

# GET /agents/{id}/verify — 60 lookups per IP per minute (public, enumeration risk)
agent_verify_limiter = SlidingWindowRateLimiter(max_requests=60, window_seconds=60)

# GET /federation/agents/{id} — 120 per IP per minute (called by peer nodes)
# Higher limit than verify to not break legitimate federation traffic, but still
# prevents bulk enumeration of agent certs from non-peer clients.
federation_agent_limiter = SlidingWindowRateLimiter(max_requests=120, window_seconds=60)

# GET /federation/merkle-root — 30 per IP per minute (sync is infrequent)
federation_merkle_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)

# ---------------------------------------------------------------------------
# Per-org authenticated write endpoint limiters
# Keyed by org ID — one org cannot exhaust another org's quota.
# Call as `<limiter>.by_org(org.id)` inside the route handler.
# ---------------------------------------------------------------------------

# POST /authorize — 60 authorization requests per org per minute
authorize_org_limiter = SlidingWindowRateLimiter(max_requests=60, window_seconds=60)

# POST /ledger/start — 120 ledger entries per org per minute
ledger_start_org_limiter = SlidingWindowRateLimiter(max_requests=120, window_seconds=60)

# POST /ledger/complete — 120 completions per org per minute
ledger_complete_org_limiter = SlidingWindowRateLimiter(max_requests=120, window_seconds=60)
