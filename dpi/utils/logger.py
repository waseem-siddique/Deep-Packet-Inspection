import csv
import logging
import threading
import time
from datetime import datetime
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("DPI")


class CSVLogger:
    """Thread-safe structured CSV logging with restart-safe file handling."""

    HEADER = [
        "timestamp",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "details",
        "severity",
        "geoip_src",
        "geoip_dst",
    ]

    def __init__(self, filename="dpi_report.csv", flush_interval=1.0, batch_size=100):
        self.filename = Path(filename)
        self.file = None
        self.writer = None
        self.count = 0
        self.flush_interval = flush_interval
        self.batch_size = batch_size
        self._rows_since_flush = 0
        self._last_flush = time.monotonic()
        self._lock = threading.RLock()

    def open(self, append: bool = False):
        with self._lock:
            if self.file is not None and not self.file.closed:
                return
            self.filename.parent.mkdir(parents=True, exist_ok=True)
            mode = "a" if append else "w"
            self.file = self.filename.open(mode, newline="", encoding="utf-8")
            self.writer = csv.writer(self.file)
            self._rows_since_flush = 0
            self._last_flush = time.monotonic()
            if mode == "w" or self.file.tell() == 0:
                self.writer.writerow(self.HEADER)
                self.file.flush()

    def log(
        self,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        details,
        severity="INFO",
        geoip_src="",
        geoip_dst="",
    ):
        with self._lock:
            # Append if a caller logs after a previous session was closed.
            self.open(append=True)
            self.writer.writerow(
                [
                    datetime.now().isoformat(),
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol,
                    details,
                    severity,
                    geoip_src,
                    geoip_dst,
                ]
            )
            self.count += 1
            self._rows_since_flush += 1
            if (
                severity in ("CRITICAL", "HIGH")
                or self._rows_since_flush >= self.batch_size
                or time.monotonic() - self._last_flush >= self.flush_interval
            ):
                self.flush()
            if severity in ("CRITICAL", "HIGH"):
                logger.warning(
                    "THREAT [%s] %s:%s -> %s:%s [%s] %s",
                    severity,
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    protocol,
                    details,
                )

    def flush(self):
        with self._lock:
            if self.file is not None and not self.file.closed:
                self.file.flush()
                self._rows_since_flush = 0
                self._last_flush = time.monotonic()

    def get_stats(self):
        with self._lock:
            return {"total_packets": self.count}

    def close(self):
        with self._lock:
            if self.file is not None and not self.file.closed:
                self.file.flush()
                self.file.close()
            self.file = None
            self.writer = None
