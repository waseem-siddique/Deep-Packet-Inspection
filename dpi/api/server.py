import csv
import hmac
import io
import os
from datetime import datetime

from flask import Flask, Response, jsonify, request

from ..utils.network import is_loopback_host


class APIServer:
    """REST API for interacting with the DPI engine."""

    def __init__(
        self,
        engine,
        host="127.0.0.1",
        port=8000,
        auth_token=None,
    ):
        self.engine = engine
        self.host = host
        self.port = port
        self.auth_token = (
            auth_token if auth_token is not None else os.environ.get("DPI_API_TOKEN")
        )
        if not is_loopback_host(host) and not self.auth_token:
            raise ValueError(
                "Remote API listeners require DPI_API_TOKEN or a loopback authenticating proxy"
            )
        self.app = Flask(__name__)
        self.app.before_request(self._authenticate)
        self._setup_routes()

    def _authenticate(self):
        """Optionally require a bearer token when DPI_API_TOKEN is configured."""
        if not self.auth_token or request.endpoint == "health":
            return None
        authorization = request.headers.get("Authorization", "")
        token = authorization[7:] if authorization.startswith("Bearer ") else ""
        if not token and request.headers.get("X-API-Token"):
            token = request.headers["X-API-Token"]
        if not hmac.compare_digest(token, self.auth_token):
            return jsonify({"error": "Unauthorized"}), 401
        return None

    def _setup_routes(self):
        @self.app.route("/health")
        def health():
            stats = self.engine.get_stats()
            if not isinstance(stats, dict):
                stats = {}
            return jsonify(
                {
                    "status": "healthy" if not stats.get("last_error") else "degraded",
                    "engine": "running" if self.engine._running else "stopped",
                    "errors": stats.get("errors", 0),
                    "last_error": stats.get("last_error"),
                    "timestamp": datetime.now().isoformat(),
                }
            )

        @self.app.route("/api/v1/stats")
        def stats():
            return jsonify(self.engine.get_stats())

        @self.app.route("/api/v1/protocols")
        def protocols():
            return jsonify(self.engine.get_stats().get("protocols", {}))

        @self.app.route("/api/v1/threats")
        def threats():
            current = self.engine.get_stats()
            return jsonify(
                {
                    "threats": current.get("threats", {}),
                    "severity_counts": current.get("severity_counts", {}),
                    "recent_alerts": current.get("alerts", [])[-20:],
                }
            )

        @self.app.route("/api/v1/alerts")
        def alerts():
            current = self.engine.get_stats()
            severity = request.args.get("severity")
            alert_list = current.get("alerts", [])
            if severity:
                alert_list = [
                    alert
                    for alert in alert_list
                    if alert.get("severity") == severity.upper()
                ]
            raw_limit = request.args.get("limit")
            try:
                limit = int(raw_limit) if raw_limit is not None else 50
            except (TypeError, ValueError):
                return jsonify({"error": "limit must be an integer"}), 400
            if limit < 0:
                return jsonify({"error": "limit must be non-negative"}), 400
            limit = min(limit, 1000)
            if limit == 0:
                alert_list = []
            else:
                alert_list = alert_list[-limit:]
            return jsonify(alert_list)

        @self.app.route("/api/v1/rules", methods=["GET", "POST"])
        def rules():
            if request.method == "GET":
                return jsonify(self.engine.rule_engine.to_dict())
            data = request.get_json(silent=True)
            if not isinstance(data, dict) or "rules" not in data:
                return jsonify({"error": "Invalid format"}), 400
            try:
                self.engine.rule_engine.set_rules(data["rules"])
            except (TypeError, ValueError) as exc:
                return jsonify({"error": str(exc)}), 400
            return jsonify(
                {"status": "updated", "count": len(self.engine.rule_engine.rules)}
            )

        @self.app.route("/api/v1/signatures", methods=["GET", "POST"])
        def signatures():
            if request.method == "GET":
                return jsonify(
                    [
                        {
                            "name": signature.name,
                            "pattern": signature.pattern,
                            "severity": signature.severity,
                            "description": signature.description,
                        }
                        for signature in self.engine.signature_matcher.snapshot()
                    ]
                )
            data = request.get_json(silent=True)
            required = ("name", "pattern", "severity")
            if not isinstance(data, dict) or not all(key in data for key in required):
                return jsonify({"error": "Missing required fields"}), 400
            try:
                self.engine.signature_matcher.add_signature(
                    data["name"],
                    data["pattern"],
                    data["severity"],
                    data.get("description", ""),
                )
            except (TypeError, ValueError) as exc:
                return jsonify({"error": str(exc)}), 400
            return jsonify({"status": "added"}), 201

        @self.app.route("/api/v1/export/csv")
        def export_csv():
            current = self.engine.get_stats()
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["Metric", "Value"])
            writer.writerow(["Packets Processed", current.get("packets_processed", 0)])
            writer.writerow(["Unique Source IPs", current.get("unique_src_ips", 0)])
            writer.writerow(["Unique Dest IPs", current.get("unique_dst_ips", 0)])
            writer.writerow(["Bytes Transferred", current.get("bytes_transferred", 0)])
            writer.writerow(["Uptime", current.get("uptime", "N/A")])
            writer.writerow([])
            writer.writerow(["Protocol", "Count"])
            for protocol, count in current.get("protocols", {}).items():
                writer.writerow([protocol, count])
            writer.writerow([])
            writer.writerow(["Threat", "Count"])
            for threat, count in current.get("threats", {}).items():
                writer.writerow([threat, count])
            output.seek(0)
            return Response(
                output.getvalue(),
                mimetype="text/csv",
                headers={"Content-Disposition": "attachment;filename=dpi_export.csv"},
            )

        @self.app.route("/api/v1/export/json")
        def export_json():
            return jsonify(self.engine.get_stats())

    def run(self, debug=False):
        """Start the REST API server."""
        from waitress import serve

        print("API server running on http://%s:%s" % (self.host, self.port))
        print("Health check: http://%s:%s/health" % (self.host, self.port))
        serve(self.app, host=self.host, port=self.port)
