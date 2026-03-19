"""
Shared utility helpers used across API routers.
"""

from datetime import datetime, timezone


def _ts() -> str:
    """Return the current UTC time as an ISO 8601 string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
