from scapy.layers.inet import TCP


class TLSDetector:
    """Detect TLS records and extract SNI from a ClientHello."""

    TLS_CONTENT_TYPES = {0x14, 0x15, 0x16, 0x17}
    MAX_TLS_RECORD = 18432

    @staticmethod
    def detect(packet):
        if not packet.haslayer(TCP):
            return None
        payload = bytes(packet[TCP].payload)
        if len(payload) < 5:
            return None
        if payload[0] not in TLSDetector.TLS_CONTENT_TYPES or payload[1] != 0x03:
            return None
        record_length = int.from_bytes(payload[3:5], "big")
        if record_length > TLSDetector.MAX_TLS_RECORD:
            return None
        if payload[0] == 0x16 and len(payload) >= 9 and payload[5] == 0x01:
            sni = TLSDetector._extract_sni(payload)
            details = "SNI: %s" % sni if sni else "TLS ClientHello"
        else:
            details = "TLS encrypted traffic"
        return {"protocol": "TLS", "details": details}

    @staticmethod
    def _extract_sni(payload):
        """Safely parse the SNI extension from a TLS ClientHello payload."""
        try:
            # Record header (5), handshake header (4), version (2), random (32).
            offset = 43
            if offset >= len(payload):
                return None
            session_id_length = payload[offset]
            offset += 1 + session_id_length
            if offset + 2 > len(payload):
                return None
            cipher_length = int.from_bytes(payload[offset : offset + 2], "big")
            offset += 2 + cipher_length
            if offset >= len(payload):
                return None
            compression_length = payload[offset]
            offset += 1 + compression_length
            if offset + 2 > len(payload):
                return None
            extensions_length = int.from_bytes(payload[offset : offset + 2], "big")
            offset += 2
            end = min(offset + extensions_length, len(payload))
            while offset + 4 <= end:
                extension_type = int.from_bytes(payload[offset : offset + 2], "big")
                extension_length = int.from_bytes(
                    payload[offset + 2 : offset + 4], "big"
                )
                offset += 4
                extension_end = offset + extension_length
                if extension_end > end:
                    return None
                if extension_type == 0:
                    if extension_length < 5 or offset + 5 > extension_end:
                        return None
                    offset += 2  # Server name list length.
                    name_type = payload[offset]
                    offset += 1
                    name_length = int.from_bytes(payload[offset : offset + 2], "big")
                    offset += 2
                    if name_type != 0 or offset + name_length > extension_end:
                        return None
                    return payload[offset : offset + name_length].decode(
                        "utf-8", errors="ignore"
                    )
                offset = extension_end
        except (IndexError, TypeError, ValueError):
            pass
        return None
