import threading
from unittest.mock import Mock

import pytest

from dpi.dashboard.app import DashboardApp


def make_dashboard():
    engine = Mock()
    engine._running = False
    engine.get_stats.return_value = {"alerts": []}
    return DashboardApp(engine), engine


def test_dashboard_defaults_and_safe_template():
    dashboard, _ = make_dashboard()
    assert dashboard.host == "127.0.0.1"
    with dashboard.app.test_client() as client:
        response = client.get("/")
        assert response.status_code == 200
        assert b"innerHTML" not in response.data
        assert b"textContent" in response.data
    dashboard.close()


def test_remote_dashboard_requires_authenticating_proxy():
    engine = Mock()
    with pytest.raises(ValueError):
        DashboardApp(engine, host="0.0.0.0")


def test_dashboard_stop_route_requests_shutdown():
    dashboard, engine = make_dashboard()
    engine._running = True
    with dashboard.app.test_client() as client:
        response = client.post("/api/stop")
        assert response.status_code == 200
        assert response.get_json()["status"] == "stopping"
    engine.stop.assert_called()
    dashboard.close()


def test_broadcast_runs_while_engine_is_stopped():
    dashboard, _ = make_dashboard()
    emitted = threading.Event()
    dashboard.socketio.emit = Mock(side_effect=lambda *args: emitted.set())
    dashboard.start_broadcast()
    assert emitted.wait(1)
    dashboard.close()
