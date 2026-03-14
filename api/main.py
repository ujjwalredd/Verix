"""
Verix Trust Infrastructure API
================================
Trust infrastructure for AI agents communicating across organizational
boundaries via the Google A2A protocol.

Three components:
  - Agent Identity Registry      (POST /agents, GET /agents/{id}/verify)
  - Cross-Org Transaction Ledger (POST /ledger/start, POST /ledger/complete)
  - Trust Policy Engine          (POST /authorize, POST /policies)

Run locally:
  uvicorn api.main:app --reload --port 8000
"""

import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from api.database import create_all_tables

logger = logging.getLogger("verix")


@asynccontextmanager
async def lifespan(application: FastAPI):
    create_all_tables()
    logger.info("Verix API started. All database tables verified.")
    yield


app = FastAPI(
    title="Verix Trust Infrastructure API",
    lifespan=lifespan,
    description=(
        "Cryptographic identity verification, tamper-proof audit ledger, "
        "and bilateral policy enforcement for cross-organizational AI agent "
        "communication (Google A2A protocol)."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)


# ---------------------------------------------------------------------------
# Consistent error response format throughout the API
# ---------------------------------------------------------------------------

def _error_body(error_code: str, message: str) -> dict:
    return {
        "error_code": error_code,
        "message": message,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    # Routers raise HTTPException(detail=dict) — return the dict directly.
    if isinstance(exc.detail, dict) and "error_code" in exc.detail:
        return JSONResponse(status_code=exc.status_code, content=exc.detail)
    return JSONResponse(
        status_code=exc.status_code,
        content=_error_body("HTTP_ERROR", str(exc.detail)),
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    errors = exc.errors()
    parts = []
    for e in errors:
        loc = " -> ".join(str(x) for x in e["loc"])
        parts.append(f"{loc}: {e['msg']}")
    return JSONResponse(
        status_code=422,
        content=_error_body("VALIDATION_ERROR", "; ".join(parts)),
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled exception on %s %s", request.method, request.url)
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

@app.get("/health", tags=["System"], summary="Health check")
def health():
    """Returns 200 when the service is operational."""
    return {"status": "ok", "service": "verix", "version": "1.0.0"}


@app.get("/public-key", tags=["System"], summary="Hybrid public keys for certificate verification")
def public_key():
    """
    Returns both public keys used to sign all agent certificates.

    Every certificate carries TWO independent signatures:
      - Ed25519 (RFC 8032): classical, deterministic, constant-time
      - ML-DSA-65 (NIST FIPS 204): post-quantum, resistant to Shor's algorithm

    Both must verify for a certificate to be considered valid. Any party
    can independently verify certificates using these keys without trusting
    the Verix verify endpoint.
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
# Routers (imported after app creation to avoid circular imports)
# ---------------------------------------------------------------------------

from api.routers import agents, authorize, ledger, organizations, policies  # noqa: E402

app.include_router(organizations.router)
app.include_router(agents.router)
app.include_router(authorize.router)
app.include_router(ledger.router)
app.include_router(policies.router)
