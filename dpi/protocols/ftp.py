from scapy.layers.inet import TCP


class FTPDetector:
    """Detect FTP commands and responses in either direction."""

    FTP_COMMANDS = [
        "USER",
        "PASS",
        "RETR",
        "STOR",
        "LIST",
        "QUIT",
        "PORT",
        "PASV",
        "CWD",
        "DELE",
        "MKD",
        "RMD",
    ]

    @staticmethod
    def detect(packet):
        if not packet.haslayer(TCP):
            return None
        tcp = packet[TCP]
        if tcp.sport != 21 and tcp.dport != 21:
            return None
        payload = bytes(tcp.payload)
        if not payload:
            return None
        text = payload.decode("utf-8", errors="ignore").strip()
        if not text:
            return None
        upper = text.upper()
        for command in FTPDetector.FTP_COMMANDS:
            if (
                upper == command
                or upper.startswith(command + " ")
                or upper.startswith(command + "\t")
            ):
                if command == "PASS":
                    return {
                        "protocol": "FTP",
                        "details": "Command: PASS ***",
                        "command": "PASS",
                    }
                return {
                    "protocol": "FTP",
                    "details": "Command: %s" % text[:50],
                    "command": command,
                }
        if len(text) >= 3 and text[:3].isdigit():
            return {
                "protocol": "FTP",
                "details": "Response: %s" % text[:50],
                "command": "RESPONSE",
            }
        return None
