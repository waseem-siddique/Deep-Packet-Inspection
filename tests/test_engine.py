from unittest.mock import Mock

import pytest
from scapy.all import IP, TCP, Raw, wrpcap

from dpi.engine import DPIEngine


def make_engine(tmp_path, **kwargs):
    return DPIEngine(output_csv=str(tmp_path / "report.csv"), **kwargs)


def test_rule_alerts_are_reported_and_logged(tmp_path):
    engine = make_engine(tmp_path)
    packet = (
        IP(src="1.2.3.4", dst="10.0.0.99")
        / TCP(sport=1234, dport=4444)
        / Raw(load=b"hello")
    )
    result = engine.process_packet(packet)
    stats = engine.get_stats()
    assert result["severity"] == "CRITICAL"
    assert any(
        alert.get("rule") == "Block Traffic to Malicious IPs"
        for alert in stats["alerts"]
    )
    assert "Block Traffic to Malicious IPs" in (tmp_path / "report.csv").read_text()
    engine.close()


def test_split_tcp_signature_is_detected_once(tmp_path):
    engine = make_engine(tmp_path)
    first = (
        IP(src="1.2.3.4", dst="5.6.7.8")
        / TCP(sport=1234, dport=9999, seq=100)
        / Raw(load=b"UNION ")
    )
    second = (
        IP(src="1.2.3.4", dst="5.6.7.8")
        / TCP(sport=1234, dport=9999, seq=106)
        / Raw(load=b"SELECT * FROM users")
    )
    engine.process_packet(first)
    assert engine.get_stats()["alerts"] == []
    engine.process_packet(second)
    engine.process_packet(second)  # Retransmission must not duplicate the alert.
    alerts = engine.get_stats()["alerts"]
    assert len([alert for alert in alerts if alert["threat"] == "SQL Injection"]) == 1
    engine.close()


def test_out_of_order_tcp_segments_are_reassembled(tmp_path):
    engine = make_engine(tmp_path)
    engine.signature_matcher.add_signature("Split", "split-me", "HIGH", "")
    first = (
        IP(src="1.2.3.4", dst="5.6.7.8")
        / TCP(sport=1234, dport=9999, seq=100)
        / Raw(load=b"split-")
    )
    second = (
        IP(src="1.2.3.4", dst="5.6.7.8")
        / TCP(sport=1234, dport=9999, seq=106)
        / Raw(load=b"me")
    )
    engine.process_packet(second)
    assert not any(alert["threat"] == "Split" for alert in engine.get_stats()["alerts"])
    engine.process_packet(first)
    assert (
        len(
            [
                alert
                for alert in engine.get_stats()["alerts"]
                if alert["threat"] == "Split"
            ]
        )
        == 1
    )
    engine.close()


def test_geoip_results_are_included(tmp_path):
    engine = make_engine(tmp_path)
    engine.geoip.lookup = Mock(
        side_effect=lambda ip: (
            {"country": "Testland", "city": "Test City"} if ip == "1.2.3.4" else {}
        )
    )
    packet = IP(
        bytes(
            IP(src="1.2.3.4", dst="5.6.7.8")
            / TCP(sport=1234, dport=80)
            / Raw(load=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        )
    )
    result = engine.process_packet(packet)
    assert result["geoip_src"] == "Testland"
    assert result["geoip_src_details"]["city"] == "Test City"
    engine.csv_logger.flush()
    assert "Testland" in (tmp_path / "report.csv").read_text()
    engine.close()


def test_pcap_engine_can_restart_without_closed_file(tmp_path):
    pcap = tmp_path / "one.pcap"
    request = (
        IP(src="1.2.3.4", dst="5.6.7.8")
        / TCP(sport=1234, dport=80, seq=1)
        / Raw(load=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    )
    wrpcap(str(pcap), [IP(bytes(request))])
    engine = DPIEngine(pcap_file=str(pcap), output_csv=str(tmp_path / "report.csv"))
    engine.start()
    engine.start()
    assert engine.get_stats()["packets_processed"] == 2
    assert engine.get_stats()["last_error"] is None
    engine.close()


def test_failed_start_cleans_up_state(tmp_path):
    engine = make_engine(tmp_path, pcap_file=str(tmp_path / "missing.pcap"))
    with pytest.raises(FileNotFoundError):
        engine.start()
    assert engine._running is False
    assert engine.csv_logger.file is None
    engine.close()


def test_live_sniffer_is_stopped_and_released(tmp_path, monkeypatch):
    instances = []

    class FakeThread:
        def is_alive(self):
            return False

        def join(self, timeout=None):
            return None

    class FakeSniffer:
        def __init__(self, **kwargs):
            self.running = False
            self.thread = FakeThread()
            self.exception = None
            self.stopped = False
            instances.append(self)

        def start(self):
            self.running = True

        def stop(self, join=False):
            self.running = False
            self.stopped = True

        def join(self, timeout=None):
            return None

    monkeypatch.setattr("dpi.engine.AsyncSniffer", FakeSniffer)
    engine = make_engine(tmp_path, interface="eth0")
    engine.start()
    assert instances[0].stopped
    assert engine._running is False
    assert engine._sniffer is None
    engine.close()


def test_stop_wakes_active_sniffer(tmp_path):
    engine = make_engine(tmp_path)
    sniffer = Mock()
    sniffer.running = True
    engine._sniffer = sniffer
    engine._running = True
    engine.stop()
    sniffer.stop.assert_called_once_with(join=False)
    assert engine._running is False
    engine.close()
