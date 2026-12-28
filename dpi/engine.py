import logging
import threading
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, Optional

from scapy.all import IP, TCP, UDP, IPv6, PcapReader, Raw
from scapy.sendrecv import AsyncSniffer

from .detection import RuleEngine, SignatureMatcher
from .geoip import GeoIPMapper
from .protocols import DNSDetector, FTPDetector, HTTPDetector, SSHDetector, TLSDetector
from .utils.logger import CSVLogger

logger = logging.getLogger("DPI")


class _FlowState:
    """Sequence-aware buffer for one directional TCP flow."""

    def __init__(self):
        self.base_seq = None
        self.segments = {}
        self.buffer = bytearray()
        self.matched = set()


class DPIEngine:
    """Core deep packet inspection engine for live capture and PCAP files."""

    MAX_FLOW_BUFFER = 1024 * 1024
    MAX_FLOWS = 10000
    MAX_ALERTS = 1000
    SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

    def __init__(
        self,
        interface: Optional[str] = None,
        pcap_file: Optional[str] = None,
        output_csv: str = "dpi_report.csv",
        geoip_db: Optional[str] = None,
        rules_file: Optional[str] = None,
    ):
        self.interface = interface
        self.pcap_file = pcap_file
        self.csv_logger = CSVLogger(output_csv)
        self.geoip = GeoIPMapper(geoip_db)
        self.signature_matcher = SignatureMatcher()
        # Backwards-compatible alias; both names now reference one matcher.
        self.matcher = self.signature_matcher
        self.rule_engine = RuleEngine(rules_file)
        self.detectors = [
            HTTPDetector(),
            DNSDetector(),
            TLSDetector(),
            SSHDetector(),
            FTPDetector(),
        ]
        self.stats = {
            "packets_processed": 0,
            "protocols": defaultdict(int),
            "threats": defaultdict(int),
            "severity_counts": defaultdict(int),
            "bytes_transferred": 0,
            "start_time": None,
            "unique_src_ips": set(),
            "unique_dst_ips": set(),
            "alerts": [],
            "errors": 0,
            "last_error": None,
        }
        self._running = False
        self._closed = False
        self._has_started = False
        self._lock = threading.RLock()
        self._lifecycle_lock = threading.RLock()
        self._flow_lock = threading.RLock()
        self._flows = {}
        self._sniffer = None

    @staticmethod
    def _ip_layer(packet):
        layer = packet.getlayer(IP)
        if layer is not None:
            return layer
        return packet.getlayer(IPv6)

    @staticmethod
    def _synthetic_packet(packet, payload, src_ip, dst_ip, src_port, dst_port):
        """Make a packet view for detectors when a flow has more data."""
        if src_ip == "???" or dst_ip == "???":
            ip_layer = IP()
        elif packet.haslayer(IPv6):
            ip_layer = IPv6(src=src_ip, dst=dst_ip)
        else:
            ip_layer = IP(src=src_ip, dst=dst_ip)
        return (
            ip_layer
            / TCP(sport=src_port, dport=dst_port, seq=packet[TCP].seq)
            / Raw(load=payload)
        )

    def _flow_key(self, src_ip, dst_ip, src_port, dst_port):
        return (src_ip, dst_ip, src_port, dst_port)

    def _match_tcp(self, packet, src_ip, dst_ip, src_port, dst_port):
        """Reassemble a directional TCP stream and return new signature matches."""
        key = self._flow_key(src_ip, dst_ip, src_port, dst_port)
        payload = bytes(packet[TCP].payload)
        with self._flow_lock:
            state = self._flows.get(key)
            if state is None:
                if len(self._flows) >= self.MAX_FLOWS:
                    # Bound memory use during long-running or malicious captures.
                    oldest = next(iter(self._flows))
                    del self._flows[oldest]
                state = _FlowState()
                self._flows[key] = state
            if payload:
                sequence = int(packet[TCP].seq)
                previous = state.segments.get(sequence)
                if previous is not None and len(previous) >= len(payload):
                    payload = b""
                else:
                    state.segments[sequence] = payload
                    if state.base_seq is None or sequence < state.base_seq:
                        state.base_seq = sequence
            if state.base_seq is not None:
                # Rebuild the contiguous stream from the lowest observed sequence.
                # This handles retransmissions, overlaps, and out-of-order segments.
                buffer = bytearray()
                cursor = state.base_seq
                for segment_sequence in sorted(state.segments):
                    if segment_sequence > cursor:
                        break
                    data = state.segments[segment_sequence]
                    if segment_sequence + len(data) <= cursor:
                        continue
                    if segment_sequence < cursor:
                        data = data[cursor - segment_sequence :]
                    buffer.extend(data)
                    cursor += len(data)
                state.buffer = buffer
                buffered_bytes = sum(len(data) for data in state.segments.values())
                if buffered_bytes > self.MAX_FLOW_BUFFER:
                    # Drop an excessively large flow instead of allowing unbounded growth.
                    state.segments = {sequence: payload} if payload else {}
                    state.base_seq = sequence if payload else None
                    state.buffer = bytearray(payload)
                    state.matched.clear()
            flow_payload = bytes(state.buffer)
            text = flow_payload.decode("utf-8", errors="ignore")
            spans = self.signature_matcher.match_spans(text)
            matches = []
            for signature, match in spans:
                marker = (key, signature.name, match.start(), match.end())
                if marker not in state.matched:
                    state.matched.add(marker)
                    matches.append(
                        (signature.name, signature.severity, signature.description)
                    )
            return matches, flow_payload

    def _record_alert(
        self,
        name,
        severity,
        description,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        geoip_src,
        geoip_dst,
        rule=None,
        action=None,
    ):
        alert = {
            "timestamp": datetime.now().isoformat(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "threat": name,
            "severity": severity,
            "description": description,
        }
        if rule is not None:
            alert["rule"] = rule
            alert["action"] = action or "log"
        with self._lock:
            self.stats["threats"][name] += 1
            self.stats["severity_counts"][severity] += 1
            self.stats["alerts"].append(alert)
            if len(self.stats["alerts"]) > self.MAX_ALERTS:
                self.stats["alerts"] = self.stats["alerts"][-500:]
        self.csv_logger.log(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            ("Rule: %s - %s" % (rule, description)) if rule else description,
            severity,
            geoip_src,
            geoip_dst,
        )

    def process_packet(self, packet) -> Optional[Dict[str, Any]]:
        """Process one packet through detection, rules, GeoIP, and reporting."""
        with self._lock:
            self.stats["packets_processed"] += 1

        src_ip = dst_ip = "???"
        src_port = dst_port = 0
        ip_layer = self._ip_layer(packet)
        if ip_layer is not None:
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            with self._lock:
                self.stats["unique_src_ips"].add(src_ip)
                self.stats["unique_dst_ips"].add(dst_ip)
                self.stats["bytes_transferred"] += len(packet)

        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            original_payload = bytes(packet[TCP].payload)
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            original_payload = bytes(packet[UDP].payload)
        else:
            original_payload = b""

        src_geo = self.geoip.lookup(src_ip) if src_ip != "???" else {}
        dst_geo = self.geoip.lookup(dst_ip) if dst_ip != "???" else {}
        geoip_src = src_geo.get("country", "")
        geoip_dst = dst_geo.get("country", "")

        detected = None
        for detector in self.detectors:
            try:
                result = detector.detect(packet)
            except Exception:
                logger.exception(
                    "Protocol detector failed for %s", type(detector).__name__
                )
                continue
            if result:
                detected = result
                break

        if packet.haslayer(TCP):
            threats, flow_payload = self._match_tcp(
                packet, src_ip, dst_ip, src_port, dst_port
            )
        else:
            flow_payload = original_payload
            threats = self.signature_matcher.match(
                flow_payload.decode("utf-8", errors="ignore")
            )

        # A second detection pass can use reassembled data when the first
        # segment did not contain a complete application message.
        if (
            detected is None
            and packet.haslayer(TCP)
            and flow_payload != original_payload
        ):
            synthetic = self._synthetic_packet(
                packet, flow_payload, src_ip, dst_ip, src_port, dst_port
            )
            for detector in self.detectors:
                try:
                    result = detector.detect(synthetic)
                except Exception:
                    continue
                if result:
                    detected = result
                    break

        protocol_str = "OTHER"
        details = ""
        command = ""
        if detected:
            protocol_str = detected.get("protocol", "OTHER")
            details = detected.get("details", "")
            command = detected.get("command", "")
            with self._lock:
                self.stats["protocols"][protocol_str] += 1

        payload_str = flow_payload.decode("utf-8", errors="ignore")
        packet_info = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": str(src_port),
            "dst_port": str(dst_port),
            "protocol": protocol_str,
            "details": details,
            "command": command,
            "payload": payload_str[:2000],
            "payload_length": len(flow_payload),
        }
        rule_alerts = self.rule_engine.evaluate(packet_info)
        severity = "INFO"
        for name, threat_severity, description in threats:
            self._record_alert(
                name,
                threat_severity,
                description,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                protocol_str,
                geoip_src,
                geoip_dst,
            )
            if (
                self.SEVERITY_RANK.get(threat_severity, 0)
                > self.SEVERITY_RANK[severity]
            ):
                severity = threat_severity
        for alert in rule_alerts:
            self._record_alert(
                alert["rule"],
                alert["severity"],
                alert["message"],
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                protocol_str,
                geoip_src,
                geoip_dst,
                rule=alert["rule"],
                action=alert.get("action"),
            )
            if (
                self.SEVERITY_RANK.get(alert["severity"], 0)
                > self.SEVERITY_RANK[severity]
            ):
                severity = alert["severity"]

        if detected and not threats and not rule_alerts:
            self.csv_logger.log(
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                protocol_str,
                details,
                "INFO",
                geoip_src,
                geoip_dst,
            )

        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol_str,
            "details": details,
            "severity": severity,
            "geoip_src": geoip_src,
            "geoip_dst": geoip_dst,
            "geoip_src_details": src_geo,
            "geoip_dst_details": dst_geo,
        }

    def _clear_flows(self):
        with self._flow_lock:
            self._flows.clear()

    def _stop_sniffer(self, sniffer):
        if sniffer is None:
            return
        try:
            if sniffer.running:
                sniffer.stop(join=False)
        except Exception as exc:
            logger.debug("Sniffer stop failed: %s", exc)

    def _run_live(self, handle_packet):
        sniffer = AsyncSniffer(iface=self.interface, prn=handle_packet, store=False)
        with self._lifecycle_lock:
            self._sniffer = sniffer
        sniffer.start()
        try:
            while self._running:
                thread = sniffer.thread
                if thread is None or not thread.is_alive():
                    break
                thread.join(timeout=0.2)
            if not self._running:
                self._stop_sniffer(sniffer)
            sniffer.join(timeout=5)
            if sniffer.exception is not None:
                raise sniffer.exception
        finally:
            self._stop_sniffer(sniffer)
            with self._lifecycle_lock:
                if self._sniffer is sniffer:
                    self._sniffer = None

    def start(self, packet_callback=None):
        """Start one capture session; a session can be started again after stopping."""
        with self._lifecycle_lock:
            if self._closed:
                raise RuntimeError("Engine is closed")
            if self._running:
                raise RuntimeError("Engine is already running")
            self._running = True
            with self._lock:
                self.stats["start_time"] = datetime.now()
                self.stats["last_error"] = None
            self._clear_flows()
        logger.info("DPI Engine starting...")
        try:
            self.csv_logger.open(append=self._has_started)
            self._has_started = True

            def handle_packet(packet):
                try:
                    result = self.process_packet(packet)
                except Exception as exc:
                    with self._lock:
                        self.stats["errors"] += 1
                        self.stats["last_error"] = str(exc)
                    logger.exception("Failed to process packet")
                    return
                if packet_callback and result:
                    packet_callback(result)

            if self.pcap_file:
                logger.info("Reading packets from %s", self.pcap_file)
                reader = PcapReader(self.pcap_file)
                try:
                    for packet in reader:
                        if not self._running:
                            break
                        handle_packet(packet)
                finally:
                    reader.close()
            else:
                logger.info(
                    "Sniffing on interface %s... (Ctrl+C to stop)", self.interface
                )
                self._run_live(handle_packet)
        except Exception as exc:
            with self._lock:
                self.stats["last_error"] = str(exc)
            logger.exception("DPI Engine stopped with an error")
            raise
        finally:
            with self._lifecycle_lock:
                self._running = False
                self._sniffer = None
            self.csv_logger.close()
            logger.info(
                "Engine stopped. %s packets processed.",
                self.stats["packets_processed"],
            )

    def stop(self):
        """Request capture shutdown and wake an active live sniffer."""
        with self._lifecycle_lock:
            self._running = False
            sniffer = self._sniffer
        self._stop_sniffer(sniffer)

    def close(self):
        """Stop capture and release engine resources permanently."""
        self.stop()
        with self._lifecycle_lock:
            self._closed = True
        self.csv_logger.close()
        self.geoip.close()

    def get_stats(self) -> Dict[str, Any]:
        """Return a consistent snapshot of current engine statistics."""
        with self._lock:
            start_time = self.stats["start_time"]
            return {
                "packets_processed": self.stats["packets_processed"],
                "protocols": dict(self.stats["protocols"]),
                "threats": dict(self.stats["threats"]),
                "severity_counts": dict(self.stats["severity_counts"]),
                "bytes_transferred": self.stats["bytes_transferred"],
                "unique_src_ips": len(self.stats["unique_src_ips"]),
                "unique_dst_ips": len(self.stats["unique_dst_ips"]),
                "alerts": list(self.stats["alerts"][-50:]),
                "uptime": str(datetime.now() - start_time) if start_time else "N/A",
                "running": self._running,
                "errors": self.stats["errors"],
                "last_error": self.stats["last_error"],
            }
