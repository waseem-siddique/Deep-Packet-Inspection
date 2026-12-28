from scapy.layers.dns import DNS


class DNSDetector:
    """Detect DNS queries and responses."""

    @staticmethod
    def detect(packet):
        if not packet.haslayer(DNS):
            return None
        dns = packet[DNS]
        if dns.qr == 0:
            question = dns.qd
            if isinstance(question, (list, tuple)):
                question = question[0] if question else None
            qname = getattr(question, "qname", b"") if question else b""
            if isinstance(qname, bytes):
                qname = qname.decode("utf-8", errors="ignore")
            return {
                "protocol": "DNS",
                "details": "Query %s" % (qname or ""),
                "command": "QUERY",
            }
        return {
            "protocol": "DNS",
            "details": "DNS response",
            "command": "RESPONSE",
        }
