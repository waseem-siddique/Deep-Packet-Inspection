import logging
import threading

from flask import Flask, jsonify, render_template
from flask_socketio import SocketIO

from ..utils.network import is_loopback_host

logger = logging.getLogger("DPI")


class DashboardApp:
    """Web-based dashboard for real-time packet monitoring."""

    def __init__(self, engine, host="127.0.0.1", port=5000):
        self.engine = engine
        self.host = host
        self.port = port
        if not is_loopback_host(host):
            raise ValueError(
                "Remote dashboard listeners require a loopback authenticating reverse proxy"
            )
        self.app = Flask(__name__, template_folder="templates")
        # Same-origin SocketIO traffic only; do not allow arbitrary origins.
        self.socketio = SocketIO(self.app, cors_allowed_origins=None)
        self._setup_routes()
        self._thread = None
        self._broadcast_thread = None
        self._broadcast_stop = threading.Event()
        self._lifecycle_lock = threading.RLock()

    def _setup_routes(self):
        @self.app.route("/")
        def index():
            return render_template("dashboard.html")

        @self.app.route("/api/stats")
        def stats():
            return jsonify(self.engine.get_stats())

        @self.app.route("/api/alerts")
        def alerts():
            return jsonify(self.engine.get_stats().get("alerts", []))

        @self.app.route("/api/start", methods=["POST"])
        def start_engine():
            with self._lifecycle_lock:
                if self.engine._running or (
                    self._thread is not None and self._thread.is_alive()
                ):
                    return jsonify({"status": "already_running"})
                self._thread = threading.Thread(
                    target=self.engine.start,
                    kwargs={"packet_callback": self._on_packet},
                    daemon=True,
                )
                self._thread.start()
            self.start_broadcast()
            return jsonify({"status": "started"})

        @self.app.route("/api/stop", methods=["POST"])
        def stop_engine():
            self.engine.stop()
            return jsonify({"status": "stopping"})

    def _on_packet(self, packet_info):
        self.socketio.emit("packet", packet_info)

    def _broadcast_loop(self):
        while not self._broadcast_stop.is_set():
            try:
                self.socketio.emit("stats", self.engine.get_stats())
            except Exception as exc:
                logger.debug("Dashboard stats broadcast failed: %s", exc)
            self._broadcast_stop.wait(1)

    def start_broadcast(self):
        """Start one persistent stats broadcaster, including while stopped."""
        with self._lifecycle_lock:
            if self._broadcast_thread is not None and self._broadcast_thread.is_alive():
                return
            self._broadcast_stop.clear()
            self._broadcast_thread = threading.Thread(
                target=self._broadcast_loop, daemon=True
            )
            self._broadcast_thread.start()

    def run(self, debug=False):
        self.start_broadcast()
        self.socketio.run(self.app, host=self.host, port=self.port, debug=debug)

    def close(self):
        self._broadcast_stop.set()
        self.engine.stop()
        with self._lifecycle_lock:
            threads = [self._broadcast_thread, self._thread]
        for thread in threads:
            if thread is not None and thread.is_alive():
                thread.join(timeout=2)
