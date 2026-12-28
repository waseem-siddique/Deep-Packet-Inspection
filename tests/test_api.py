from unittest.mock import Mock

import pytest

from dpi.api.server import APIServer
from dpi.detection.rules import RuleEngine
from dpi.detection.signatures import SignatureMatcher


def make_engine():
    engine = Mock()
    engine._running = False
    engine.get_stats.return_value = {
        "packets_processed": 100,
        "protocols": {"HTTP": 50, "DNS": 30},
        "threats": {},
        "severity_counts": {},
        "unique_src_ips": 5,
        "unique_dst_ips": 3,
        "bytes_transferred": 1024,
        "uptime": "0:05:00",
        "alerts": [
            {"threat": "SQL Injection", "severity": "CRITICAL"},
            {"threat": "Suspicious UA", "severity": "LOW"},
        ],
        "errors": 0,
        "last_error": None,
    }
    engine.rule_engine = RuleEngine()
    engine.signature_matcher = SignatureMatcher()
    return engine


def test_api_defaults_to_loopback():
    server = APIServer(make_engine())
    assert server.host == "127.0.0.1"


def test_remote_api_requires_authentication():
    with pytest.raises(ValueError):
        APIServer(make_engine(), host="0.0.0.0")
    server = APIServer(make_engine(), host="0.0.0.0", auth_token="secret")
    assert server.host == "0.0.0.0"


def test_health_and_stats_endpoints():
    server = APIServer(make_engine())
    with server.app.test_client() as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.get_json()["status"] == "healthy"
        assert client.get("/api/v1/stats").get_json()["packets_processed"] == 100


def test_alerts_filter_and_limit_validation():
    server = APIServer(make_engine())
    with server.app.test_client() as client:
        response = client.get("/api/v1/alerts?severity=CRITICAL")
        assert len(response.get_json()) == 1
        assert client.get("/api/v1/alerts?limit=0").get_json() == []
        assert client.get("/api/v1/alerts?limit=-1").status_code == 400
        assert client.get("/api/v1/alerts?limit=nope").status_code == 400


def test_signature_post_updates_active_matcher_and_validates_regex():
    engine = make_engine()
    server = APIServer(engine)
    with server.app.test_client() as client:
        response = client.post(
            "/api/v1/signatures",
            json={"name": "runtime", "pattern": "needle", "severity": "HIGH"},
        )
        assert response.status_code == 201
        assert engine.matcher.match("needle")
        before = len(engine.signature_matcher.signatures)
        assert (
            client.post(
                "/api/v1/signatures",
                json={"name": "bad", "pattern": "[", "severity": "LOW"},
            ).status_code
            == 400
        )
        assert len(engine.signature_matcher.signatures) == before


def test_rules_post_validates_before_replacing():
    engine = make_engine()
    server = APIServer(engine)
    with server.app.test_client() as client:
        response = client.post(
            "/api/v1/rules",
            json={"rules": [{"name": "DNS", "conditions": {"protocol": "DNS"}}]},
        )
        assert response.status_code == 200
        assert len(engine.rule_engine.rules) == 1
        assert client.post("/api/v1/rules", json={"rules": "bad"}).status_code == 400
        assert len(engine.rule_engine.rules) == 1


def test_optional_bearer_authentication():
    server = APIServer(make_engine(), auth_token="secret")
    with server.app.test_client() as client:
        assert client.get("/api/v1/stats").status_code == 401
        assert client.get("/health").status_code == 200
        response = client.get(
            "/api/v1/stats", headers={"Authorization": "Bearer secret"}
        )
        assert response.status_code == 200


def test_export_csv():
    server = APIServer(make_engine())
    with server.app.test_client() as client:
        response = client.get("/api/v1/export/csv")
        assert response.status_code == 200
        assert "text/csv" in response.content_type


def test_run_uses_declared_waitress_server(monkeypatch):
    server = APIServer(make_engine(), host="127.0.0.1", port=8123)
    calls = {}

    def fake_serve(app, host, port):
        calls.update({"app": app, "host": host, "port": port})

    monkeypatch.setattr("waitress.serve", fake_serve)
    server.run()
    assert calls["app"] is server.app
    assert calls["host"] == "127.0.0.1"
    assert calls["port"] == 8123
