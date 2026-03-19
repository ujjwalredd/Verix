"""
Structured logging configuration for Verix.

Configures the root logger to emit compact JSON (LOG_FORMAT=json, default)
or human-readable text (LOG_FORMAT=text, useful for local dev).

JSON log record fields:
  asctime    — ISO 8601 UTC timestamp
  levelname  — DEBUG / INFO / WARNING / ERROR / CRITICAL
  name       — logger name (e.g. verix.federation)
  message    — log message
  + any extras passed via extra={} in logging calls
    (request_id, org_id, agent_id, path, method, duration_ms, …)

Call setup_logging() once in the FastAPI lifespan before any other startup
work so all subsequent log calls use the correct format.
"""

import logging
import sys


def setup_logging(log_level: str = "INFO", log_format: str = "json") -> None:
    """
    Configure the root logger. Idempotent — safe to call multiple times
    (subsequent calls replace any existing handlers).
    """
    level = getattr(logging, log_level.upper(), logging.INFO)

    handler = logging.StreamHandler(sys.stdout)

    if log_format.lower() == "json":
        from pythonjsonlogger import jsonlogger  # type: ignore[import-untyped]

        formatter = jsonlogger.JsonFormatter(
            fmt="%(asctime)s %(levelname)s %(name)s %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
            rename_fields={"asctime": "timestamp", "levelname": "level", "name": "logger"},
        )
    else:
        formatter = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )

    handler.setFormatter(formatter)

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)

    # Suppress noisy third-party loggers that flood output at INFO
    for noisy in (
        "uvicorn.access",
        "sqlalchemy.engine",
        "sqlalchemy.pool",
        "httpx",
        "urllib3.connectionpool",
    ):
        logging.getLogger(noisy).setLevel(logging.WARNING)
