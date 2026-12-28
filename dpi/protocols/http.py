import re

from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.layers.inet import TCP

_REQUEST_LINE = re.compile(
    rb"^(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT)\s+\S+\s+HTTP/\d(?:\.\d)?",
    re.IGNORECASE,
)
_RESPONSE_LINE = re.compile(rb"^HTTP/\d(?:\.\d)?\s+\d{3}", re.IGNORECASE)


def _text(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="ignore")
    return str(value)


def _field(packet, name, default=None):
    try:
        return getattr(packet, name)
    except (AttributeError, KeyError):
        return default


class HTTPDetector:
    """Detect and parse HTTP requests and responses, including raw payloads."""

    @staticmethod
    def detect(packet):
        try:
            if packet.haslayer(HTTPRequest):
                request = packet[HTTPRequest]
                method = _text(_field(request, "Method")) or "UNKNOWN"
                host = _text(_field(request, "Host"))
                path = _text(_field(request, "Path"))
                return {
                    "protocol": "HTTP",
                    "details": "Request %s %s%s" % (method, host, path),
                    "command": method,
                }
        except Exception:
            # Fall through to raw parsing for malformed or partial packets.
            pass
        try:
            if packet.haslayer(HTTPResponse):
                response = packet[HTTPResponse]
                code = _text(_field(response, "Status_Code"))
                reason = _text(
                    _field(response, "Reason_Phrase", _field(response, "Reason", ""))
                )
                return {
                    "protocol": "HTTP",
                    "details": "Response %s %s" % (code, reason),
                    "command": "RESPONSE",
                }
        except Exception:
            pass

        if not packet.haslayer(TCP):
            return None
        payload = bytes(packet[TCP].payload)
        if not payload:
            return None
        try:
            if _RESPONSE_LINE.match(payload):
                response = HTTPResponse(payload)
                code = _text(_field(response, "Status_Code"))
                reason = _text(
                    _field(response, "Reason_Phrase", _field(response, "Reason", ""))
                )
                return {
                    "protocol": "HTTP",
                    "details": "Response %s %s" % (code, reason),
                    "command": "RESPONSE",
                }
            if _REQUEST_LINE.match(payload):
                request = HTTPRequest(payload)
                method = _text(_field(request, "Method")) or "UNKNOWN"
                host = _text(_field(request, "Host"))
                path = _text(_field(request, "Path"))
                return {
                    "protocol": "HTTP",
                    "details": "Request %s %s%s" % (method, host, path),
                    "command": method,
                }
        except Exception:
            return None
        return None
