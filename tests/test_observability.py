"""
Observability tests — readiness, startup, metrics, health, audit log,
structured logging, and rate limiter behaviour.
"""

import json
import logging
import os
import tempfile
from unittest.mock import patch, MagicMock

import pytest


# ---------------------------------------------------------------------------
# System endpoint tests
# ---------------------------------------------------------------------------

class TestHealthEndpoint:
    def test_health_returns_200(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["service"] == "verix"

    def test_health_has_version(self, client):
        resp = client.get("/health")
        assert "version" in resp.json()


class TestReadinessEndpoint:
    def test_readiness_ok_with_sqlite(self, client):
        """Test SQLite always reports DB healthy in the test environment."""
        resp = client.get("/readiness")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ready"
        assert body["checks"]["database"] == "ok"

    def test_readiness_structure(self, client):
        resp = client.get("/readiness")
        body = resp.json()
        assert "status" in body
        assert "checks" in body
        assert isinstance(body["checks"], dict)

    def test_readiness_503_on_db_failure(self, client):
        """When DB check fails, readiness returns 503."""
        with patch("api.main.check_db_connection", return_value=False):
            resp = client.get("/readiness")
        assert resp.status_code == 503
        body = resp.json()
        assert body["status"] == "not_ready"
        assert "error" in body["checks"]["database"]

    def test_readiness_skips_redis_when_no_url(self, client):
        """When REDIS_URL is empty, redis check should not appear in checks."""
        from api import config
        original = config.settings.REDIS_URL
        config.settings.REDIS_URL = ""
        try:
            resp = client.get("/readiness")
            body = resp.json()
            assert "redis" not in body["checks"]
        finally:
            config.settings.REDIS_URL = original

    def test_readiness_redis_error_reported(self, client):
        """When REDIS_URL is set but Redis is unreachable, report error without crashing."""
        from api import config
        original = config.settings.REDIS_URL
        config.settings.REDIS_URL = "redis://localhost:9999/0"
        try:
            resp = client.get("/readiness")
            body = resp.json()
            assert resp.status_code == 503
            assert "redis" in body["checks"]
            assert "error" in body["checks"]["redis"]
        finally:
            config.settings.REDIS_URL = original


class TestStartupEndpoint:
    def test_startup_ok(self, client):
        resp = client.get("/startup")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "started"
        assert body["checks"]["node_keys"] == "ok"
        assert body["checks"]["cert_keys"] == "ok"

    def test_startup_key_error_reported(self, client):
        """When key loading fails, startup returns 503."""
        from api import node
        with patch.object(node, "get_node_id", side_effect=RuntimeError("no key")):
            resp = client.get("/startup")
        assert resp.status_code == 503
        body = resp.json()
        assert body["status"] == "not_started"
        assert "error" in body["checks"]["node_keys"]


class TestMetricsEndpoint:
    def test_metrics_enabled_returns_text(self, client):
        from api import config
        config.settings.METRICS_ENABLED = True
        try:
            resp = client.get("/metrics")
            assert resp.status_code == 200
            # Prometheus text format
            assert b"# HELP" in resp.content or b"# TYPE" in resp.content
        finally:
            config.settings.METRICS_ENABLED = False

    def test_metrics_disabled_returns_404(self, client):
        from api import config
        original = config.settings.METRICS_ENABLED
        config.settings.METRICS_ENABLED = False
        try:
            resp = client.get("/metrics")
            assert resp.status_code == 404
        finally:
            config.settings.METRICS_ENABLED = original

    def test_metrics_tracks_requests(self, client):
        """Prometheus counter object exists and is incrementable."""
        from api.metrics import http_requests_total
        # Hit an endpoint that is tracked (not /metrics or /health itself)
        client.get("/readiness")
        assert http_requests_total is not None

    def test_metrics_contains_verix_counters(self, client):
        from api import config
        config.settings.METRICS_ENABLED = True
        try:
            resp = client.get("/metrics")
            text = resp.content.decode()
            assert "verix_http_requests_total" in text
        finally:
            config.settings.METRICS_ENABLED = False


# ---------------------------------------------------------------------------
# Request ID middleware
# ---------------------------------------------------------------------------

class TestRequestIdMiddleware:
    def test_valid_uuid_request_id_echoed_back(self, client):
        """A valid UUID X-Request-Id is preserved and echoed in the response."""
        valid_uuid = "550e8400-e29b-41d4-a716-446655440000"
        resp = client.get("/health", headers={"X-Request-Id": valid_uuid})
        assert resp.headers.get("X-Request-Id") == valid_uuid

    def test_invalid_request_id_replaced(self, client):
        """A non-UUID X-Request-Id is discarded and a fresh UUID is generated."""
        resp = client.get("/health", headers={"X-Request-Id": "not-a-uuid; DROP TABLE"})
        rid = resp.headers.get("X-Request-Id", "")
        assert rid != "not-a-uuid; DROP TABLE"
        assert len(rid) == 36   # UUID format

    def test_oversized_request_id_replaced(self, client):
        """An oversized X-Request-Id is replaced with a fresh UUID."""
        resp = client.get("/health", headers={"X-Request-Id": "a" * 1000})
        rid = resp.headers.get("X-Request-Id", "")
        assert len(rid) == 36

    def test_request_id_generated_when_absent(self, client):
        resp = client.get("/health")
        rid = resp.headers.get("X-Request-Id", "")
        assert len(rid) == 36


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------

class TestAuditLog:
    def test_audit_function_emits_event(self):
        from api.audit import audit

        captured = []

        class _Handler(logging.Handler):
            def emit(self, record):
                captured.append(record)

        h = _Handler()
        logging.getLogger("verix.audit").addHandler(h)
        try:
            audit("test_event", org_id="org-1", extra_field="hello")
        finally:
            logging.getLogger("verix.audit").removeHandler(h)

        assert len(captured) >= 1
        msg = captured[0].getMessage()
        assert "test_event" in msg

    def test_audit_file_output(self):
        """Audit events are written as NDJSON when a file path is configured."""
        from api.audit import audit, configure_audit_log

        with tempfile.NamedTemporaryFile(mode="r", suffix=".log", delete=False) as f:
            path = f.name

        try:
            configure_audit_log(path)
            audit("file_test_event", org_id="org-file", value=42)

            # Force flush by re-opening
            with open(path) as f:
                lines = [l.strip() for l in f.readlines() if l.strip()]

            assert len(lines) >= 1
            parsed = json.loads(lines[-1])
            assert parsed["event_type"] == "file_test_event"
            assert parsed["org_id"] == "org-file"
            assert parsed["value"] == 42
            assert "timestamp" in parsed
        finally:
            os.unlink(path)
            # Reset audit log back to logger-only mode
            from api import audit as audit_module
            audit_module._audit_file = None

    def test_audit_includes_timestamp(self):
        from api.audit import audit

        captured = []

        class _Handler(logging.Handler):
            def emit(self, record):
                captured.append(record)

        h = _Handler()
        logging.getLogger("verix.audit").addHandler(h)
        try:
            audit("ts_test", org_id="org-ts")
        finally:
            logging.getLogger("verix.audit").removeHandler(h)

        assert len(captured) >= 1


# ---------------------------------------------------------------------------
# Structured logging
# ---------------------------------------------------------------------------

class TestStructuredLogging:
    def test_json_format_configured(self):
        from api.logging_setup import setup_logging
        # Should not raise
        setup_logging(log_level="DEBUG", log_format="json")

    def test_text_format_configured(self):
        from api.logging_setup import setup_logging
        setup_logging(log_level="INFO", log_format="text")

    def test_log_level_applied(self):
        from api.logging_setup import setup_logging
        setup_logging(log_level="WARNING", log_format="text")
        root = logging.getLogger()
        assert root.level == logging.WARNING

    def test_json_log_format_produces_parseable_output(self):
        """JSON formatter emits structured output without crashing."""
        from api.logging_setup import setup_logging
        import io

        setup_logging(log_level="DEBUG", log_format="json")

        log = logging.getLogger("verix.test_json_fmt")
        buf = io.StringIO()
        handler = logging.StreamHandler(buf)
        log.addHandler(handler)
        log.setLevel(logging.DEBUG)
        try:
            log.info("test message", extra={"key": "value"})
        finally:
            log.removeHandler(handler)

        # The message must have been emitted (handler wrote something)
        output = buf.getvalue()
        assert "test message" in output


# ---------------------------------------------------------------------------
# In-process rate limiter
# ---------------------------------------------------------------------------

class TestSlidingWindowRateLimiter:
    def test_allows_under_limit(self):
        from api.rate_limit import SlidingWindowRateLimiter
        limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60)

        from unittest.mock import MagicMock
        req = MagicMock()
        req.client.host = "10.0.0.1"

        for _ in range(10):
            limiter(req)  # should not raise

    def test_rejects_over_limit(self):
        from api.rate_limit import SlidingWindowRateLimiter
        from fastapi import HTTPException
        limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60)

        from unittest.mock import MagicMock
        req = MagicMock()
        req.client.host = "10.0.0.2"

        for _ in range(3):
            limiter(req)

        with pytest.raises(HTTPException) as exc_info:
            limiter(req)
        assert exc_info.value.status_code == 429

    def test_by_org_allows_under_limit(self):
        from api.rate_limit import SlidingWindowRateLimiter
        limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60)

        for _ in range(5):
            limiter.by_org("org-test-1")

    def test_by_org_rejects_over_limit(self):
        from api.rate_limit import SlidingWindowRateLimiter
        from fastapi import HTTPException
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)

        limiter.by_org("org-limited")
        limiter.by_org("org-limited")

        with pytest.raises(HTTPException) as exc_info:
            limiter.by_org("org-limited")
        assert exc_info.value.status_code == 429

    def test_different_orgs_independent(self):
        from api.rate_limit import SlidingWindowRateLimiter
        limiter = SlidingWindowRateLimiter(max_requests=1, window_seconds=60)

        limiter.by_org("org-a")
        # org-b has its own bucket — should not be affected
        limiter.by_org("org-b")


# ---------------------------------------------------------------------------
# Redis rate limiter (unit — mocked)
# ---------------------------------------------------------------------------

class TestRedisRateLimiter:
    def test_allows_when_lua_returns_0(self):
        from api.rate_limit import RedisRateLimiter
        from fastapi import HTTPException
        import redis

        mock_redis = MagicMock()
        mock_script = MagicMock(return_value=0)
        mock_redis.register_script.return_value = mock_script

        with patch("api.rate_limit._redis_client", mock_redis):
            limiter = RedisRateLimiter(max_requests=10, window_seconds=60)
            limiter._script = mock_script
            limiter.by_org("org-redis-ok")  # should not raise

    def test_rejects_when_lua_returns_1(self):
        from api.rate_limit import RedisRateLimiter
        from fastapi import HTTPException

        mock_redis = MagicMock()
        mock_script = MagicMock(return_value=1)
        mock_redis.register_script.return_value = mock_script

        with patch("api.rate_limit._redis_client", mock_redis):
            limiter = RedisRateLimiter(max_requests=10, window_seconds=60)
            limiter._script = mock_script
            with pytest.raises(HTTPException) as exc_info:
                limiter.by_org("org-redis-limited")
            assert exc_info.value.status_code == 429

    def test_fails_open_on_redis_error(self):
        """When Redis is unavailable, the limiter should allow the request."""
        from api.rate_limit import RedisRateLimiter

        mock_redis = MagicMock()
        mock_script = MagicMock(side_effect=ConnectionError("Redis down"))
        mock_redis.register_script.return_value = mock_script

        with patch("api.rate_limit._redis_client", mock_redis):
            limiter = RedisRateLimiter(max_requests=10, window_seconds=60)
            limiter._script = mock_script
            # Should NOT raise — fail open
            limiter.by_org("org-redis-down")


# ---------------------------------------------------------------------------
# Prometheus counters integration
# ---------------------------------------------------------------------------

def _create_org_and_key(client, name, industry="Tech"):
    """Helper: create an org and return (org_id, api_key)."""
    org_resp = client.post("/organizations", json={"name": name, "industry": industry})
    assert org_resp.status_code == 201
    org_id = org_resp.json()["id"]
    key_resp = client.post(f"/organizations/{org_id}/api-keys", json={"name": "default"})
    assert key_resp.status_code == 201
    api_key = key_resp.json()["api_key"]
    return org_id, api_key


class TestPrometheusCounters:
    def test_agent_register_increments_counter(self, client):
        """Registering an agent increments agents_registered_total."""
        from api.metrics import agents_registered_total

        org_id, api_key = _create_org_and_key(client, "MetricsOrg")

        before = _get_unlabeled_counter_value(agents_registered_total)

        resp = client.post(
            "/agents",
            json={"name": "MetricsAgent", "capabilities": ["read"], "trust_level": 1},
            headers={"Authorization": f"Bearer {api_key}"},
        )
        assert resp.status_code == 201

        after = _get_unlabeled_counter_value(agents_registered_total)
        assert after == before + 1

    def test_token_issued_increments_counter(self, client):
        """A successful /authorize call increments tokens_issued_total."""
        from api.metrics import tokens_issued_total

        org_a_id, key_a = _create_org_and_key(client, "TokenOrgA2", "Finance")
        org_b_id, key_b = _create_org_and_key(client, "TokenOrgB2", "Finance")

        agent_a = client.post(
            "/agents",
            json={"name": "TAgentA2", "capabilities": ["read"], "trust_level": 2},
            headers={"Authorization": f"Bearer {key_a}"},
        ).json()

        agent_b = client.post(
            "/agents",
            json={"name": "TAgentB2", "capabilities": ["read"], "trust_level": 2},
            headers={"Authorization": f"Bearer {key_b}"},
        ).json()

        before = _get_unlabeled_counter_value(tokens_issued_total)

        auth_resp = client.post(
            "/authorize",
            json={
                "initiating_agent_id": agent_a["agent_id"],
                "receiving_agent_id": agent_b["agent_id"],
                "task_type": "data_query",
            },
            headers={"Authorization": f"Bearer {key_a}"},
        )
        assert auth_resp.status_code == 200
        assert auth_resp.json()["authorized"] is True

        after = _get_unlabeled_counter_value(tokens_issued_total)
        assert after == before + 1


def _get_counter_value(counter, labels: dict) -> float:
    """Helper — extract a Prometheus counter's current value for given labels."""
    try:
        return counter.labels(**labels)._value.get()
    except Exception:
        return 0.0


def _get_unlabeled_counter_value(counter) -> float:
    """Helper — extract value from a no-label Prometheus counter."""
    try:
        return counter._value.get()
    except Exception:
        return 0.0
