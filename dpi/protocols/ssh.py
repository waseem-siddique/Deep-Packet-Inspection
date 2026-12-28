from scapy.layers.inet import TCP


class SSHDetector:
    """Detect SSH banners and SSH connection packets."""

    @staticmethod
    def detect(packet):
        if not packet.haslayer(TCP):
            return None
        tcp = packet[TCP]
        if tcp.sport != 22 and tcp.dport != 22:
            return None
        payload = bytes(tcp.payload)
        if payload.startswith(b"SSH-"):
            banner = payload.split(b"\r\n")[0].decode(errors="ignore")
            return {"protocol": "SSH", "details": "Banner: %s" % banner}
        if not payload:
            return {"protocol": "SSH", "details": "SSH connection"}
        return None
