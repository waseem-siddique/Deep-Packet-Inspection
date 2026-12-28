from scapy.all import IP, TCP, UDP, Raw
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.http import HTTPRequest, HTTPResponse

from dpi.protocols.dns import DNSDetector
from dpi.protocols.ftp import FTPDetector
from dpi.protocols.http import HTTPDetector
from dpi.protocols.ssh import SSHDetector
from dpi.protocols.tls import TLSDetector


class TestHTTPDetector:
    def test_detect_http_get_request(self):
        packet = (
            IP()
            / TCP(dport=80)
            / HTTPRequest(Method=b"GET", Host=b"example.com", Path=b"/index.html")
        )
        result = HTTPDetector.detect(packet)
        assert result["protocol"] == "HTTP"
        assert "GET" in result["details"]
        assert "example.com" in result["details"]

    def test_detect_http_response_with_scapy_field_compatibility(self):
        try:
            response = HTTPResponse(Status_Code=b"200", Reason_Phrase=b"OK")
        except AttributeError:
            response = HTTPResponse(Status_Code=b"200", Reason=b"OK")
        packet = IP() / TCP(sport=80) / response
        result = HTTPDetector.detect(packet)
        assert result["protocol"] == "HTTP"
        assert "200" in result["details"]
        assert "OK" in result["details"]

    def test_detect_raw_http_response(self):
        raw = (
            IP()
            / TCP(sport=80, dport=12345)
            / Raw(load=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        )
        result = HTTPDetector.detect(IP(bytes(raw)))
        assert result["protocol"] == "HTTP"
        assert "200" in result["details"]

    def test_non_http_packet(self):
        packet = IP() / TCP(dport=80) / Raw(load=b"Not HTTP data")
        assert HTTPDetector.detect(packet) is None

    def test_legacy_reason_field_is_supported(self):
        class LegacyResponse:
            Status_Code = b"200"
            Reason = b"OK"

        class LegacyPacket:
            def haslayer(self, layer):
                return layer is HTTPResponse

            def __getitem__(self, layer):
                return LegacyResponse()

        result = HTTPDetector.detect(LegacyPacket())
        assert result["details"] == "Response 200 OK"


class TestDNSDetector:
    def test_detect_dns_query(self):
        packet = IP() / UDP(dport=53) / DNS(qr=0, qd=DNSQR(qname=b"google.com"))
        result = DNSDetector.detect(packet)
        assert result["protocol"] == "DNS"
        assert "google.com" in result["details"]

    def test_detect_dns_response(self):
        packet = IP() / UDP(sport=53) / DNS(qr=1)
        assert DNSDetector.detect(packet)["protocol"] == "DNS"

    def test_non_dns_packet(self):
        packet = IP() / UDP(dport=53) / Raw(load=b"Not DNS")
        assert DNSDetector.detect(packet) is None


class TestTLSDetector:
    def test_plain_http_on_tls_port_is_not_tls(self):
        packet = IP() / TCP(dport=443) / Raw(load=b"GET / HTTP/1.1\r\n\r\n")
        assert TLSDetector.detect(packet) is None

    def test_tls_record_in_both_directions(self):
        payload = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01"
        for tcp in (TCP(dport=443), TCP(sport=443, dport=50000)):
            result = TLSDetector.detect(IP() / tcp / Raw(load=payload))
            assert result["protocol"] == "TLS"

    def test_sni_extraction(self):
        name = b"example.com"
        server_name_list = b"\x00" + len(name).to_bytes(2, "big") + name
        sni_data = len(server_name_list).to_bytes(2, "big") + server_name_list
        extension = b"\x00\x00" + len(sni_data).to_bytes(2, "big") + sni_data
        body = (
            b"\x03\x03"
            + b"\x00" * 32
            + b"\x00"
            + b"\x00\x02\x13\x01"
            + b"\x01\x00"
            + len(extension).to_bytes(2, "big")
            + extension
        )
        handshake = b"\x01" + len(body).to_bytes(3, "big") + body
        record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
        result = TLSDetector.detect(IP() / TCP(dport=443) / Raw(load=record))
        assert result["details"] == "SNI: example.com"


class TestSSHDetector:
    def test_detect_ssh_banner(self):
        packet = IP() / TCP(sport=22) / Raw(load=b"SSH-2.0-OpenSSH_8.9p1\r\n")
        result = SSHDetector.detect(packet)
        assert result["protocol"] == "SSH"
        assert "OpenSSH" in result["details"]

    def test_non_ssh_payload_is_not_ssh(self):
        packet = IP() / TCP(dport=22) / Raw(load=b"Not SSH")
        assert SSHDetector.detect(packet) is None


class TestFTPDetector:
    def test_detect_ftp_user_command(self):
        packet = IP() / TCP(dport=21) / Raw(load=b"USER admin\r\n")
        result = FTPDetector.detect(packet)
        assert result["protocol"] == "FTP"
        assert result["command"] == "USER"

    def test_detect_ftp_pass_masked(self):
        packet = IP() / TCP(dport=21) / Raw(load=b"PASS secret123\r\n")
        result = FTPDetector.detect(packet)
        assert result["details"] == "Command: PASS ***"
        assert result["command"] == "PASS"

    def test_detect_ftp_response_from_server(self):
        packet = IP() / TCP(sport=21, dport=50000) / Raw(load=b"230 OK\r\n")
        assert FTPDetector.detect(packet)["protocol"] == "FTP"

    def test_non_ftp_packet(self):
        packet = IP() / TCP(dport=80) / Raw(load=b"Not FTP")
        assert FTPDetector.detect(packet) is None
