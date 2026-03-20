"""
HTTP client for querying peer Verix nodes.

Flow for federated agent lookup
--------------------------------
1. authorize.py tries to find the receiving agent locally — not found.
2. It calls lookup_agent_from_peers(agent_id, db) here.
3. We iterate known peer nodes, query GET {peer}/federation/agents/{agent_id}.
4. The peer returns a signed response.
5. We verify the signature against the peer's stored public key.
6. On success we cache the agent + its org locally (source="federated") so
   the existing authorize / policy / ledger code works unchanged.
7. We return the cached Agent ORM object.

Cached federated records
------------------------
- Org:   stored with status="federated". Not authenticatable — purely a
         reference anchor for policy rules and ledger entries.
- Agent: stored with source="federated", federated_node_url set.
         Refreshed automatically if its certificate has expired.

Merkle root sync
----------------
Either org in a bilateral pair can call sync_merkle_root() to compare
their locally-computed root against the peer's. A mismatch means the
ledger history has diverged — either data corruption or tampering.

DNS rebinding protection
------------------------
All outbound requests use _pinned_get(), which calls resolve_safe_url()
to resolve the hostname ONCE, validate the IP, then connects directly to
the resolved IP address via urllib3. This prevents DNS rebinding attacks
where an attacker changes DNS between the SSRF validation check and the
actual TCP connection. The original hostname is preserved for TLS SNI so
certificate validation still works correctly for HTTPS.
"""

import hashlib
import json
import logging
import time
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlencode, urlparse

import urllib3

from api.node import verify_peer_signature
from api.ssrf import resolve_safe_url

logger = logging.getLogger("verix.federation")


def _request_timeout() -> int:
    from api.config import settings
    return settings.FEDERATION_REQUEST_TIMEOUT


def _peer_lookup_budget() -> int:
    from api.config import settings
    return settings.FEDERATION_PEER_LOOKUP_BUDGET


def _max_response_bytes() -> int:
    from api.config import settings
    return settings.FEDERATION_MAX_RESPONSE_BYTES


# ---------------------------------------------------------------------------
# DNS-pinned HTTP helper
# ---------------------------------------------------------------------------

def _pinned_get(url: str, params: dict | None = None) -> dict | None:
    """
    DNS-pinned GET request — prevents DNS rebinding attacks.

    1. Calls resolve_safe_url() to validate and resolve the hostname ONCE.
    2. Connects directly to the resolved IP via urllib3 (no second DNS lookup).
    3. Preserves the original hostname as the TLS SNI name and Host header
       so HTTPS certificate validation works correctly.

    Returns:
      dict  — parsed JSON body on 2xx response
      None  — HTTP 404 (peer doesn't know this resource)

    Raises:
      ValueError  — URL fails SSRF policy (blocked IP, metadata endpoint, etc.)
      OSError     — connection or HTTP error
    """
    # Append query parameters to the URL string before parsing
    if params:
        sep = "&" if "?" in url else "?"
        url = url + sep + urlencode(params)

    parsed = urlparse(url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

    # resolve_safe_url validates SSRF policy and resolves hostname ONCE
    hostname, resolved_ip, port, scheme = resolve_safe_url(base_url)

    timeout_secs = _request_timeout()
    timeout = urllib3.Timeout(connect=timeout_secs, read=timeout_secs)
    headers = {"Host": hostname, "Accept": "application/json"}

    if scheme == "https":
        # server_hostname sets TLS SNI and certificate validation target.
        # We connect to resolved_ip but validate the cert against hostname —
        # this is correct and prevents DNS rebinding without breaking TLS.
        try:
            pool = urllib3.HTTPSConnectionPool(
                host=resolved_ip,
                port=port,
                server_hostname=hostname,   # urllib3 2.x
                timeout=timeout,
                retries=False,
            )
        except TypeError:
            pool = urllib3.HTTPSConnectionPool(
                host=resolved_ip,
                port=port,
                assert_hostname=hostname,   # urllib3 1.x fallback
                timeout=timeout,
                retries=False,
            )
    else:
        pool = urllib3.HTTPConnectionPool(
            host=resolved_ip,
            port=port,
            timeout=timeout,
            retries=False,
        )

    try:
        response = pool.request("GET", path, headers=headers)
    except urllib3.exceptions.HTTPError as exc:
        raise OSError(f"Connection to {url} failed: {exc}") from exc

    if response.status == 404:
        return None
    if response.status < 200 or response.status >= 300:
        raise OSError(f"HTTP {response.status} from {url}")

    # NOTE: urllib3 with preload_content=True (the default) has already read
    # the full body into memory before we reach this check. This guard prevents
    # *processing* oversized responses (JSON parse, DB write) but does NOT
    # prevent the initial memory allocation. A full fix requires
    # preload_content=False with manual streaming and a byte counter.
    max_bytes = _max_response_bytes()
    if len(response.data) > max_bytes:
        raise OSError(
            f"Response from {url} exceeded size limit ({len(response.data)} > {max_bytes} bytes)"
        )

    try:
        return json.loads(response.data.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise OSError(f"Invalid JSON from {url}: {exc}") from exc


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def _get_peer_nodes(db):
    """Return all known peer nodes from the DB."""
    from api.models import PeerNode
    return db.query(PeerNode).all()


def discover_node(node_url: str) -> Optional[dict]:
    """
    Fetch the /.well-known/verix document from a peer node.

    Does NOT verify the signature — the caller must do that after they
    have obtained and confirmed the peer's public key out-of-band.
    Returns the raw dict or None on failure.
    """
    url = node_url.rstrip("/") + "/.well-known/verix"
    try:
        return _pinned_get(url)
    except ValueError as exc:
        logger.warning("SSRF check rejected node_url %s: %s", node_url, exc)
        return None
    except OSError as exc:
        logger.warning("Failed to discover node at %s: %s", url, exc)
        return None


def lookup_agent_from_peers(agent_id: str, db) -> Optional[object]:
    """
    Query all known peer nodes for an agent with the given ID.

    Returns a cached Agent ORM object (source="federated") on success,
    or None if no peer knows this agent.

    A total wall-clock budget of _PEER_LOOKUP_BUDGET seconds is enforced so
    that a large number of slow or unreachable peers cannot block an authorize
    request for an unbounded amount of time.
    """
    from api.models import PeerNode

    peers = db.query(PeerNode).all()
    budget = _peer_lookup_budget()
    deadline = time.monotonic() + budget

    for peer in peers:
        if time.monotonic() >= deadline:
            logger.warning(
                "lookup_agent_from_peers: budget of %ds exhausted before checking all peers",
                budget,
            )
            break
        agent = _query_peer_for_agent(peer, agent_id, db)
        if agent is not None:
            peer.last_seen_at = datetime.now(timezone.utc)
            db.commit()
            return agent
    return None


def _query_peer_for_agent(peer, agent_id: str, db) -> Optional[object]:
    """
    Query a single peer node for an agent. Verifies the response signature.
    Caches the agent locally on success.
    """
    url = peer.node_url.rstrip("/") + f"/federation/agents/{agent_id}"
    try:
        data = _pinned_get(url)
    except ValueError as exc:
        logger.warning("SSRF check rejected peer URL %s: %s", peer.node_url, exc)
        return None
    except OSError as exc:
        logger.warning("Federation lookup failed for peer %s: %s", peer.node_url, exc)
        return None

    if data is None:
        return None  # peer returned 404 — doesn't know this agent

    # --- Verify peer signature ---
    signed_at = data.get("signed_at")
    signature = data.get("signature")
    if not signed_at or not signature:
        logger.warning("Peer %s returned unsigned federation response", peer.node_url)
        return None

    payload = {k: v for k, v in data.items() if k not in ("signature", "signed_at")}

    valid, reason = verify_peer_signature(
        payload=payload,
        signed_at=signed_at,
        signature_b64=signature,
        peer_public_key_ed25519_b64=peer.node_public_key_ed25519,
    )
    if not valid:
        logger.warning(
            "Peer %s signature verification failed for agent %s: %s",
            peer.node_url, agent_id, reason,
        )
        return None

    if not peer.verified:
        logger.warning(
            "Using TOFU (unverified) peer %s for agent %s. "
            "Manually verify the peer's public key.",
            peer.node_url, agent_id,
        )

    return _cache_federated_agent(data, peer.node_url, db)


def _cache_federated_agent(data: dict, peer_node_url: str, db) -> Optional[object]:
    """
    Upsert a federated agent and its org into the local DB.

    If the agent already exists (previously cached), refreshes its cert.
    Returns the Agent ORM object, or None if required fields are missing.
    """
    from api.models import Agent, Organization
    from api.crypto import verify_certificate

    # --- Validate required fields before any bare access (fix: KeyError → None) ---
    agent_id = data.get("agent_id")
    org_id = data.get("org_id")
    cert = data.get("certificate")

    if not agent_id or not org_id or not isinstance(cert, dict):
        logger.warning(
            "Peer %s returned federated agent response missing required fields "
            "(agent_id=%r, org_id=%r, certificate present=%s)",
            peer_node_url, agent_id, org_id, cert is not None,
        )
        return None

    # --- Cryptographically verify certificate before caching ---
    # A rogue peer could return a cert with an invalid signature. Caching it
    # would let unsigned agents pass subsequent authorize() cert checks.
    cert_valid, cert_reason = verify_certificate(cert)
    if not cert_valid:
        logger.warning(
            "Peer %s returned federated agent %s with invalid certificate: %s — not caching",
            peer_node_url, agent_id, cert_reason,
        )
        return None

    # --- Agent-ID/cert binding check ---
    # A malicious peer can return a response where data["agent_id"] differs
    # from cert["agent_id"]. verify_certificate() only checks the signature
    # and expiry — it does not validate this binding. Authorize.py's binding
    # check would deny the authorization, but the mismatched record would
    # still pollute the DB. Reject it here before writing anything.
    if cert.get("agent_id") != agent_id:
        logger.warning(
            "Peer %s returned federated agent %s whose certificate is bound to "
            "a different agent_id (%r) — not caching",
            peer_node_url, agent_id, cert.get("agent_id"),
        )
        return None

    cert_json_str = json.dumps(cert, sort_keys=True)
    cert_hash = hashlib.sha256(cert_json_str.encode("utf-8")).hexdigest()

    expires_at = None
    if cert.get("expires_at"):
        try:
            expires_at = datetime.strptime(
                cert["expires_at"], "%Y-%m-%dT%H:%M:%SZ"
            ).replace(tzinfo=timezone.utc)
        except ValueError:
            pass

    # Ensure the remote org exists locally as a shadow record
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if org is None:
        raw_org_name = data.get("org_name", f"Federated Org ({org_id[:8]})")
        org = Organization(
            id=org_id,
            name=str(raw_org_name)[:200] if raw_org_name else f"Federated Org ({org_id[:8]})",
            status="federated",
        )
        db.add(org)

    # --- Sanitize peer-supplied values before writing to the DB ---
    # A rogue peer can return arbitrary values; these are the attack vectors:
    #   capabilities: strip commas from each capability to prevent injection of
    #     fake capabilities when the comma-separated string is re-parsed
    #   trust_level: clamp to [1, 5] — a value of 99 would pass every policy check
    #   name: truncate to 200 chars — unbounded string causes index/column overflow
    raw_caps = data.get("capabilities", [])
    if not isinstance(raw_caps, list):
        raw_caps = []
    sanitized_caps = ",".join(
        cap.replace(",", "").strip()
        for cap in raw_caps
        if isinstance(cap, str) and cap.strip()
    )
    raw_trust = data.get("trust_level", 1)
    sanitized_trust = max(1, min(5, int(raw_trust) if isinstance(raw_trust, (int, float)) else 1))
    raw_name = data.get("name", agent_id)
    sanitized_name = str(raw_name)[:200] if raw_name else agent_id

    # Upsert the agent
    agent = db.query(Agent).filter(Agent.id == agent_id).first()
    if agent is None:
        agent = Agent(
            id=agent_id,
            org_id=org_id,
            name=sanitized_name,
            capabilities=sanitized_caps,
            trust_level=sanitized_trust,
            certificate=cert_json_str,
            cert_hash=cert_hash,
            expires_at=expires_at,
            source="federated",
            federated_node_url=peer_node_url,
        )
        db.add(agent)
        logger.info("Cached federated agent %s from %s", agent_id, peer_node_url)
    else:
        # Never overwrite a locally registered agent with peer-supplied data.
        # A rogue peer could supply data["agent_id"] matching a local agent's
        # UUID and a valid cert for a different agent. The cert binding check
        # in authorize.py would then block all authorizations for that agent —
        # a targeted DoS with no privilege needed beyond being a registered peer.
        if agent.source == "local":
            logger.warning(
                "Peer %s attempted to overwrite local agent %s with federated data — ignored",
                peer_node_url, agent_id,
            )
            return agent
        if agent.cert_hash != cert_hash:
            agent.certificate = cert_json_str
            agent.cert_hash = cert_hash
            agent.expires_at = expires_at
            agent.trust_level = sanitized_trust
            agent.capabilities = sanitized_caps
            logger.info("Refreshed federated agent %s from %s", agent_id, peer_node_url)

    db.commit()
    db.refresh(agent)
    return agent


def sync_merkle_root(
    peer,
    initiating_org_id: str,
    receiving_org_id: str,
    db,
) -> dict:
    """
    Compare this node's Merkle root for an org pair against the peer's.

    Returns a dict with:
      - local_root:  this node's computed root
      - peer_root:   the root returned by the peer
      - match:       True if they agree
      - peer_signed: True if the peer's response had a valid signature

    A mismatch means the ledger histories have diverged — either data
    corruption, a missing transaction, or tampering on one side.
    """
    from api.ledger_utils import compute_merkle_root, get_org_pair_leaf_hashes

    local_hashes = get_org_pair_leaf_hashes(db, initiating_org_id, receiving_org_id)
    local_root = compute_merkle_root(local_hashes)

    url = peer.node_url.rstrip("/") + "/federation/merkle-root"
    params = {
        "initiating_org_id": initiating_org_id,
        "receiving_org_id": receiving_org_id,
    }

    peer_root = None
    peer_signed = False

    try:
        resp = _pinned_get(url, params=params)
        if resp is None:
            raise OSError("Peer returned 404 for merkle-root")

        signed_at = resp.get("signed_at")
        signature = resp.get("signature")
        payload = {k: v for k, v in resp.items() if k not in ("signature", "signed_at")}

        if signed_at and signature:
            valid, reason = verify_peer_signature(
                payload=payload,
                signed_at=signed_at,
                signature_b64=signature,
                peer_public_key_ed25519_b64=peer.node_public_key_ed25519,
            )
            peer_signed = valid
            if not valid:
                logger.warning(
                    "Merkle root response from %s has invalid signature: %s",
                    peer.node_url, reason,
                )

        peer_root = payload.get("merkle_root")

    except (ValueError, OSError) as exc:
        logger.warning("Merkle sync failed with peer %s: %s", peer.node_url, exc)

    return {
        "local_root": local_root,
        "peer_root": peer_root,
        "match": local_root == peer_root,
        "peer_signed": peer_signed,
        "local_entry_count": len(local_hashes),
    }
