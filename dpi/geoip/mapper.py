import ipaddress
import logging
import os
from pathlib import Path
from typing import Dict, Optional

logger = logging.getLogger("DPI")


class GeoIPMapper:
    """Map IP addresses using a MaxMind GeoLite2 City database."""

    def __init__(self, db_path: Optional[str] = None):
        self.reader = None
        self.enabled = False
        db_path = db_path or os.environ.get("GEOIP_DB_PATH")
        if db_path is None:
            possible_paths = [
                Path("GeoLite2-City.mmdb"),
                Path("geoip/GeoLite2-City.mmdb"),
                Path("/usr/share/GeoIP/GeoLite2-City.mmdb"),
            ]
            for path in possible_paths:
                if path.exists():
                    db_path = str(path)
                    break
        if db_path:
            try:
                import geoip2.database

                self.reader = geoip2.database.Reader(db_path)
                self.enabled = True
                logger.info("GeoIP enabled with database: %s", db_path)
            except ImportError:
                logger.warning("geoip2 not installed. Install with: pip install geoip2")
            except Exception as exc:
                logger.warning("Failed to load GeoIP database: %s", exc)
        else:
            logger.info("GeoIP database not found. GeoIP mapping disabled.")

    def lookup(self, ip: str) -> Dict[str, str]:
        if not self.enabled or not self.reader:
            return {}
        if self._is_private(ip):
            return {"country": "Private Network", "city": "Local"}
        try:
            response = self.reader.city(ip)
            return {
                "country": response.country.name or "Unknown",
                "city": response.city.name or "Unknown",
                "latitude": str(response.location.latitude or ""),
                "longitude": str(response.location.longitude or ""),
            }
        except Exception:
            return {"country": "Unknown", "city": "Unknown"}

    @staticmethod
    def _is_private(ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
            return bool(
                address.is_private
                or address.is_loopback
                or address.is_link_local
                or address.is_reserved
            )
        except (ValueError, TypeError):
            return False

    def close(self):
        if self.reader:
            self.reader.close()
            self.reader = None
            self.enabled = False
