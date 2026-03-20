"""
Verix Trust Infrastructure API
================================
Trust infrastructure for AI agents communicating across organizational
boundaries.

Three core components:
  - Agent Identity Registry      (POST /agents, GET /agents, GET /agents/{id}/verify)
  - Cross-Org Transaction Ledger (POST /ledger/start, POST /ledger/complete)
  - Trust Policy Engine          (POST /authorize, POST /policies)

Run locally:
  uvicorn api.main:app --reload --port 8000

Production (single worker):
  uvicorn api.main:app --host 0.0.0.0 --port 8000 --no-access-log

Production (multi-worker — requires REDIS_URL + PostgreSQL):
  uvicorn api.main:app --host 0.0.0.0 --port 8000 --workers 4 --no-access-log
"""

import asyncio
import logging
import re
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from api.__version__ import __version__
from api.config import settings
from api.logging_setup import setup_logging

# Logging must be configured before any other api.* imports so that
# module-level loggers in those modules use the correct handler/formatter.
setup_logging(log_level=settings.LOG_LEVEL, log_format=settings.LOG_FORMAT)

from api.audit import audit, configure_audit_log          # noqa: E402
from api.database import check_db_connection, create_all_tables  # noqa: E402
from api.metrics import (                                  # noqa: E402
    REGISTRY,
    chain_integrity_checks_total,
    http_request_duration_seconds,
    http_requests_total,
)

logger = logging.getLogger("verix")


# ---------------------------------------------------------------------------
# OpenTelemetry setup (optional — only when OTEL_ENABLED=true)
# ---------------------------------------------------------------------------

def _setup_tracing(app: FastAPI) -> None:
    """Configure OTel tracing if OTEL_ENABLED=true. No-op otherwise."""
    if not settings.OTEL_ENABLED:
        return

    try:
        from opentelemetry import trace
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        from opentelemetry.sdk.resources import Resource

        resource = Resource.create({"service.name": settings.OTEL_SERVICE_NAME})
        provider = TracerProvider(resource=resource)

        if settings.OTEL_EXPORTER_OTLP_ENDPOINT:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
            exporter = OTLPSpanExporter(endpoint=settings.OTEL_EXPORTER_OTLP_ENDPOINT)
            provider.add_span_processor(BatchSpanProcessor(exporter))

        trace.set_tracer_provider(provider)
        logger.info(
            "OpenTelemetry tracing enabled",
            extra={"service": settings.OTEL_SERVICE_NAME, "endpoint": settings.OTEL_EXPORTER_OTLP_ENDPOINT},
        )
    except ImportError as exc:
        logger.warning("OTEL_ENABLED=true but OTel packages not available: %s", exc)


# ---------------------------------------------------------------------------
# Background tasks
# ---------------------------------------------------------------------------

async def _cleanup_expired_tokens() -> None:
    """Prune expired UsedToken rows every 5 minutes."""
    from api.database import SessionLocal
    from api.models import UsedToken

    while True:
        await asyncio.sleep(300)
        db = SessionLocal()
        try:
            cutoff = datetime.now(timezone.utc)
            deleted = db.query(UsedToken).filter(UsedToken.expires_at < cutoff).delete()
            db.commit()
            if deleted:
                logger.info("Pruned %d expired UsedToken row(s).", deleted)
        except Exception:
            logger.exception("Error during UsedToken cleanup.")
            db.rollback()
        finally:
            db.close()


async def _check_chain_integrity() -> None:
    """
    Verify chain hash integrity for all org pairs every 10 minutes.
    Logs CRITICAL on any mismatch; emits Prometheus counter.
    """
    from api.database import SessionLocal
    from api.ledger_utils import verify_chain_integrity
    from api.models import LedgerEntry

    while True:
        await asyncio.sleep(600)
        db = SessionLocal()
        try:
            pairs = (
                db.query(LedgerEntry.initiating_org_id, LedgerEntry.receiving_org_id)
                .distinct()
                .all()
            )
            for init_org, recv_org in pairs:
                # Count separately — yield_per() returns a lazy iterable that
                # cannot be measured with len() without consuming all rows.
                entry_count = (
                    db.query(LedgerEntry)
                    .filter(
                        LedgerEntry.initiating_org_id == init_org,
                        LedgerEntry.receiving_org_id == recv_org,
                    )
                    .count()
                )
                # yield_per streams rows in batches of 1000 — avoids loading
                # the entire history for a large org pair into memory at once.
                # Do NOT wrap in list(): that would immediately materialise all
                # rows, defeating the purpose entirely.
                entries = (
                    db.query(LedgerEntry)
                    .filter(
                        LedgerEntry.initiating_org_id == init_org,
                        LedgerEntry.receiving_org_id == recv_org,
                    )
                    .order_by(LedgerEntry.created_at.asc(), LedgerEntry.id.asc())
                    .yield_per(1000)
                )
                if not verify_chain_integrity(entries):
                    chain_integrity_checks_total.labels(result="violation").inc()
                    logger.critical(
                        "CHAIN INTEGRITY VIOLATION detected for org pair %s → %s. "
                        "A LedgerEntry may have been tampered with. "
                        "Halt operations and investigate immediately.",
                        init_org, recv_org,
                    )
                    audit(
                        "chain_integrity_alert",
                        initiating_org_id=init_org,
                        receiving_org_id=recv_org,
                        entry_count=entry_count,
                    )
                else:
                    chain_integrity_checks_total.labels(result="ok").inc()
                    logger.debug(
                        "Chain integrity OK for org pair %s → %s (%d entries).",
                        init_org, recv_org, entry_count,
                    )
        except Exception:
            logger.exception("Error during chain integrity check.")
            db.rollback()
        finally:
            db.close()


async def _timeout_stale_pending_entries() -> None:
    """
    Mark ledger entries that have been stuck in outcome='pending' for longer
    than LEDGER_STALE_TIMEOUT_HOURS as 'timed_out'.

    Without this, a client crash mid-interaction permanently consumes a slot
    in the policy-engine rate-limit window (which counts pending entries).
    Over time this silently blocks all new authorizations for an org pair.

    Runs every hour. Disabled when LEDGER_STALE_TIMEOUT_HOURS=0.
    """
    from api.database import SessionLocal
    from api.models import LedgerEntry

    while True:
        await asyncio.sleep(3600)   # check every hour
        if settings.LEDGER_STALE_TIMEOUT_HOURS <= 0:
            continue
        db = SessionLocal()
        try:
            cutoff = datetime.now(timezone.utc) - timedelta(
                hours=settings.LEDGER_STALE_TIMEOUT_HOURS
            )
            timed_out = (
                db.query(LedgerEntry)
                .filter(
                    LedgerEntry.outcome == "pending",
                    LedgerEntry.started_at < cutoff,
                )
                .all()
            )
            if timed_out:
                for entry in timed_out:
                    entry.outcome = "timed_out"
                    entry.completed_at = datetime.now(timezone.utc)
                db.commit()
                logger.warning(
                    "Marked %d stale pending ledger entr%s as timed_out "
                    "(threshold: %dh).",
                    len(timed_out),
                    "y" if len(timed_out) == 1 else "ies",
                    settings.LEDGER_STALE_TIMEOUT_HOURS,
                )
        except Exception:
            logger.exception("Error during stale pending entry cleanup.")
            db.rollback()
        finally:
            db.close()


async def _warn_expiring_certs() -> None:
    """
    Audit-log agent certificates expiring within 30 days every 6 hours.
    """
    from api.database import SessionLocal
    from api.models import Agent

    while True:
        await asyncio.sleep(21600)   # 6 hours
        db = SessionLocal()
        try:
            now = datetime.now(timezone.utc)
            # yield_per streams results in batches — avoids a full-table memory
            # spike when there are millions of active agents.
            agents = db.query(Agent).filter(Agent.status == "active").yield_per(1000)
            for agent in agents:
                if agent.expires_at is None:
                    continue
                expires = agent.expires_at
                if expires.tzinfo is None:
                    expires = expires.replace(tzinfo=timezone.utc)
                days_left = (expires - now).days
                if 0 <= days_left <= 30:
                    audit(
                        "cert_nearing_expiry",
                        agent_id=agent.id,
                        org_id=agent.org_id,
                        agent_name=agent.name,
                        expires_at=expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        days_remaining=days_left,
                    )
                    logger.warning(
                        "Agent %s (%s) certificate expires in %d day(s).",
                        agent.name, agent.id, days_left,
                    )
        except Exception:
            logger.exception("Error during certificate expiry check.")
        finally:
            db.close()


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(application: FastAPI):
    # ── Auto key generation (dev / first-run) ────────────────────────────────
    # key_init injects generated values into both os.environ and the live
    # settings object so validate_settings() and all subsequent key loads
    # see them without a process restart.
    if settings.AUTO_GENERATE_KEYS:
        from api.key_init import auto_generate_keys_if_needed
        auto_generate_keys_if_needed(settings.KEY_STORAGE_PATH)

    # ── Validate all required config ─────────────────────────────────────────
    from api.config import validate_settings
    validate_settings()

    if not settings.NODE_URL:
        logger.warning(
            "NODE_URL is not configured. This node will advertise "
            "'http://localhost:8000' to peers, which is unreachable externally. "
            "Set NODE_URL to your node's public HTTPS URL before joining any peer network."
        )

    # ── Audit log file ────────────────────────────────────────────────────────
    if settings.AUDIT_LOG_FILE:
        configure_audit_log(settings.AUDIT_LOG_FILE)

    # ── OTel tracing ─────────────────────────────────────────────────────────
    _setup_tracing(application)

    # ── Database ──────────────────────────────────────────────────────────────
    if _is_sqlite:
        logger.warning(
            "Running with SQLite (%s). SQLite does not support concurrent writes "
            "and is not suitable for production. Set DATABASE_URL to PostgreSQL.",
            settings.DATABASE_URL,
        )
    create_all_tables()
    logger.info("Verix API started. Database tables verified.")

    # ── Redis ─────────────────────────────────────────────────────────────────
    if settings.REDIS_URL:
        logger.info("Redis rate limiting enabled: %s", _redacted_url(settings.REDIS_URL))
    else:
        logger.info("In-process rate limiting active (set REDIS_URL for distributed limiting).")

    # ── Background tasks ─────────────────────────────────────────────────────
    cleanup_task = asyncio.create_task(_cleanup_expired_tokens())
    integrity_task = asyncio.create_task(_check_chain_integrity())
    expiry_task = asyncio.create_task(_warn_expiring_certs())
    stale_task = asyncio.create_task(_timeout_stale_pending_entries())

    try:
        yield
    finally:
        for task in (cleanup_task, integrity_task, expiry_task, stale_task):
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        logger.info("Verix API shut down cleanly.")


def _redacted_url(url: str) -> str:
    """Replace password in a Redis/DB URL with *** for safe logging."""
    try:
        from urllib.parse import urlparse, urlunparse
        p = urlparse(url)
        if p.password:
            netloc = p.hostname or ""
            if p.username:
                netloc = f"{p.username}:***@{netloc}"
            if p.port:
                netloc = f"{netloc}:{p.port}"
            return urlunparse(p._replace(netloc=netloc))
    except Exception:
        pass
    return url


_is_sqlite = "sqlite" in settings.DATABASE_URL.lower()

# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Verix Trust Infrastructure API",
    lifespan=lifespan,
    description=(
        "Cryptographic identity verification, tamper-proof audit ledger, "
        "and bilateral policy enforcement for cross-organizational AI agent "
        "communication."
    ),
    version=__version__,
    docs_url="/docs" if settings.DOCS_ENABLED else None,
    redoc_url="/redoc" if settings.DOCS_ENABLED else None,
)


# ---------------------------------------------------------------------------
# Middleware — order matters: outermost added last (LIFO execution)
# ---------------------------------------------------------------------------

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    """Attach a unique request ID to every request; echo it in the response.

    Accepts X-Request-Id only when it matches UUID v4 format (36 chars).
    Any other value — including log-injection payloads or oversized strings —
    is discarded and a fresh UUID is generated. This prevents a client from
    injecting arbitrary content into structured logs via this header.
    """
    incoming = request.headers.get("X-Request-Id", "")
    if incoming and _UUID_RE.match(incoming):
        request_id = incoming
    else:
        request_id = str(uuid.uuid4())
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-Id"] = request_id
    return response


@app.middleware("http")
async def logging_and_metrics_middleware(request: Request, call_next):
    """
    Structured access log + Prometheus metrics on every request.
    Skips /metrics and /health to avoid log noise and metric inflation.
    """
    path = request.url.path
    method = request.method

    start = time.monotonic()
    response = await call_next(request)
    duration = time.monotonic() - start

    status = response.status_code

    # Prometheus — use the route template (e.g. /agents/{agent_id}/verify) rather
    # than the raw path so UUIDs don't create unbounded label cardinality.
    if settings.METRICS_ENABLED and path not in ("/metrics", "/health"):
        route = request.scope.get("route")
        path_template = getattr(route, "path", path)
        http_requests_total.labels(method=method, endpoint=path_template, status_code=str(status)).inc()
        http_request_duration_seconds.labels(method=method, endpoint=path_template).observe(duration)

    # Structured access log (skip /health to avoid noise in k8s probes)
    if path != "/health":
        logger.info(
            "request",
            extra={
                "request_id": getattr(request.state, "request_id", ""),
                "method": method,
                "path": path,
                "status_code": status,
                "duration_ms": round(duration * 1000, 2),
            },
        )

    return response


@app.middleware("http")
async def otel_tracing_middleware(request: Request, call_next):
    """Propagate and emit OTel trace spans for every request."""
    if not settings.OTEL_ENABLED:
        return await call_next(request)

    try:
        from opentelemetry import trace
        from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

        propagator = TraceContextTextMapPropagator()
        ctx = propagator.extract(carrier=dict(request.headers))
        tracer = trace.get_tracer("verix")

        with tracer.start_as_current_span(
            f"{request.method} {request.url.path}",
            context=ctx,
            kind=trace.SpanKind.SERVER,
        ) as span:
            span.set_attribute("http.method", request.method)
            span.set_attribute("http.url", str(request.url.path))
            span.set_attribute("http.request_id", getattr(request.state, "request_id", ""))
            response = await call_next(request)
            span.set_attribute("http.status_code", response.status_code)
            return response
    except Exception:
        return await call_next(request)


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------

def _error_body(error_code: str, message: str) -> dict:
    return {
        "error_code": error_code,
        "message": message,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    if isinstance(exc.detail, dict) and "error_code" in exc.detail:
        return JSONResponse(status_code=exc.status_code, content=exc.detail)
    return JSONResponse(
        status_code=exc.status_code,
        content=_error_body("HTTP_ERROR", str(exc.detail)),
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    parts = []
    for e in exc.errors():
        loc = " -> ".join(str(x) for x in e["loc"])
        parts.append(f"{loc}: {e['msg']}")
    return JSONResponse(
        status_code=422,
        content=_error_body("VALIDATION_ERROR", "; ".join(parts)),
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception(
        "Unhandled exception",
        extra={
            "method": request.method,
            "path": request.url.path,
            "request_id": getattr(request.state, "request_id", ""),
        },
    )
    return JSONResponse(
        status_code=500,
        content=_error_body(
            "INTERNAL_ERROR",
            "An unexpected internal error occurred. Check server logs.",
        ),
    )


# ---------------------------------------------------------------------------
# System endpoints
# ---------------------------------------------------------------------------

@app.get("/health", tags=["System"], summary="Liveness probe")
def health():
    """Returns 200 when the process is running. Use /readiness for DB checks."""
    return {"status": "ok", "service": "verix", "version": __version__}


@app.get("/readiness", tags=["System"], summary="Readiness probe")
def readiness():
    """
    Kubernetes readiness probe.
    Checks DB connectivity (and Redis when REDIS_URL is set).
    Returns 200 when all dependencies are healthy; 503 otherwise.
    """
    checks: dict[str, str] = {}

    # Database
    if check_db_connection():
        checks["database"] = "ok"
    else:
        checks["database"] = "error: connection failed"

    # Redis (optional)
    if settings.REDIS_URL:
        try:
            import redis as redis_lib
            r = redis_lib.from_url(settings.REDIS_URL, socket_timeout=1)
            r.ping()
            checks["redis"] = "ok"
        except Exception as exc:
            logger.debug("Redis readiness check failed: %s", exc)
            checks["redis"] = "error: connection failed"

    all_ok = all(v == "ok" for v in checks.values())
    return JSONResponse(
        status_code=200 if all_ok else 503,
        content={"status": "ready" if all_ok else "not_ready", "checks": checks},
    )


@app.get("/startup", tags=["System"], summary="Startup probe")
def startup():
    """
    Kubernetes startup probe.
    Verifies cryptographic keys are loaded correctly before the node accepts traffic.
    """
    checks: dict[str, str] = {}

    try:
        from api.node import get_node_id
        get_node_id()
        checks["node_keys"] = "ok"
    except Exception as exc:
        logger.debug("Node key startup check failed: %s", exc)
        checks["node_keys"] = "error: key loading failed"

    try:
        from api.crypto import load_public_key
        load_public_key()
        checks["cert_keys"] = "ok"
    except Exception as exc:
        logger.debug("Cert key startup check failed: %s", exc)
        checks["cert_keys"] = "error: key loading failed"

    all_ok = all(v == "ok" for v in checks.values())
    return JSONResponse(
        status_code=200 if all_ok else 503,
        content={"status": "started" if all_ok else "not_started", "checks": checks},
    )


@app.get("/metrics", tags=["System"], summary="Prometheus metrics")
def metrics():
    """
    Prometheus metrics endpoint.
    Disable with METRICS_ENABLED=false.
    """
    if not settings.METRICS_ENABLED:
        return JSONResponse(
            status_code=404,
            content=_error_body("NOT_FOUND", "Metrics endpoint is disabled."),
        )
    from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
    return Response(content=generate_latest(REGISTRY), media_type=CONTENT_TYPE_LATEST)


@app.get("/public-key", tags=["System"], summary="Hybrid public keys for certificate verification")
def public_key():
    """
    Returns both public keys used to sign all agent certificates.
    Two independent signatures (Ed25519 + ML-DSA-65) — both must verify.
    """
    import base64
    from cryptography.hazmat.primitives import serialization
    from api.crypto import load_public_key, load_mldsa_public_key

    ed_pub = load_public_key()
    ed_pem = ed_pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    mldsa_pk = load_mldsa_public_key()

    return {
        "ed25519": {
            "public_key_pem": ed_pem,
            "algorithm": "Ed25519",
            "standard": "RFC 8032",
        },
        "mldsa65": {
            "public_key_b64": base64.b64encode(mldsa_pk).decode("utf-8"),
            "algorithm": "ML-DSA-65",
            "standard": "NIST FIPS 204",
            "security": "post-quantum (~128-bit PQ security)",
        },
        "signature_alg": "hybrid_ed25519_ml_dsa_65",
        "usage": "Verify agent certificate signatures — both must validate",
    }


# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------

from api.routers import agents, authorize, federation, ledger, organizations, peers, policies  # noqa: E402

app.include_router(organizations.router)
app.include_router(agents.router)
app.include_router(authorize.router)
app.include_router(ledger.router)
app.include_router(policies.router)
app.include_router(federation.router)
app.include_router(peers.router)
