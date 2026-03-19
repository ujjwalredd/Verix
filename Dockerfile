# ── Stage 1: builder ──────────────────────────────────────────────────────────
# Installs all Python dependencies (including those that need a C compiler)
# into an isolated prefix. The compiler is not copied to the final image.
FROM python:3.12-slim AS builder

WORKDIR /build

# gcc / libffi-dev needed for argon2-cffi and cryptography native extensions
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libffi-dev \
        libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt


# ── Stage 2: runtime ──────────────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

# Non-root user for least-privilege execution
RUN groupadd --system verix && useradd --system --gid verix --no-create-home verix

WORKDIR /app

# Copy compiled packages from builder
COPY --from=builder /install /usr/local

# Copy application source (no tests, no local dev files)
COPY api/       ./api/
COPY alembic/   ./alembic/
COPY alembic.ini .
COPY entrypoint.sh .

# Runtime directory for auto-generated keys (bind-mount or volume in prod)
RUN mkdir -p /data/keys && chown verix:verix /data/keys

# Make entrypoint executable
RUN chmod +x /app/entrypoint.sh

USER verix

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/readiness')" || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
