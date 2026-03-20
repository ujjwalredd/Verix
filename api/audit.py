"""
Append-only structured audit log for security-relevant events.

Every call to audit() emits an NDJSON record with at minimum:
  event_type  — snake_case event identifier
  timestamp   — UTC ISO 8601
  + any keyword arguments (org_id, agent_id, request_id, jti, …)

Output routing:
  AUDIT_LOG_FILE set → records are appended to that file (line-buffered,
                        one JSON object per line, suitable for SIEM tail)
  Not set            → records flow through the "verix.audit" Python logger,
                        which in turn writes to the structured app log stream
                        (where SIEM tools can filter by logger="verix.audit")

Design principles:
  - Writes are atomic at the OS level for small payloads (< PIPE_BUF ≈ 4KB
    on Linux) when writing to a pipe or regular file via a single write().
  - Line buffering (buffering=1) ensures each record is flushed immediately.
  - configure_audit_log() must be called once at startup; audit() is safe to
    call from any thread or async context after that.

Usage:
    from api.audit import audit
    audit("token_issued", org_id=org.id, agent_id=agent.id, jti=jti)
"""

import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any

_audit_logger = logging.getLogger("verix.audit")
_audit_file = None  # set by configure_audit_log()
_audit_lock = threading.Lock()  # serialises concurrent writes to _audit_file


def configure_audit_log(file_path: str) -> None:
    """
    Open the audit log file for appending. Call once at startup.

    Creates parent directories if they do not exist.
    Sets file permissions to 0o640 (owner rw, group r, world none).
    """
    global _audit_file
    if not file_path:
        return

    abs_path = os.path.abspath(file_path)
    os.makedirs(os.path.dirname(abs_path), exist_ok=True)

    _audit_file = open(abs_path, "a", encoding="utf-8", buffering=1)  # line-buffered

    try:
        os.chmod(abs_path, 0o640)
    except OSError:
        pass  # non-fatal — e.g. file is on a read-only overlay in container


def audit(event_type: str, **fields: Any) -> None:
    """
    Emit a structured audit event. Thread-safe.

    File writes are serialised with _audit_lock. Without the lock,
    concurrent threads can interleave json.dumps + file.write calls,
    producing malformed NDJSON lines that a SIEM cannot parse.
    """
    record: dict[str, Any] = {
        "event_type": event_type,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    record.update(fields)

    line = json.dumps(record, default=str) + "\n"

    if _audit_file is not None:
        with _audit_lock:
            _audit_file.write(line)
    else:
        _audit_logger.info(line.rstrip())
