from types import SimpleNamespace
from unittest.mock import Mock, patch

from dpi.geoip.mapper import GeoIPMapper


def test_private_and_ipv6_addresses_are_recognized():
    assert GeoIPMapper._is_private("10.0.0.1")
    assert GeoIPMapper._is_private("127.0.0.1")
    assert GeoIPMapper._is_private("fd00::1")
    assert not GeoIPMapper._is_private("8.8.8.8")
    assert not GeoIPMapper._is_private("not-an-ip")


def test_lookup_uses_reader_and_env_database_path(monkeypatch, tmp_path):
    database = tmp_path / "GeoLite2-City.mmdb"
    database.write_bytes(b"test")
    monkeypatch.setenv("GEOIP_DB_PATH", str(database))
    reader = Mock()
    reader.city.return_value = SimpleNamespace(
        country=SimpleNamespace(name="Test Country"),
        city=SimpleNamespace(name="Test City"),
        location=SimpleNamespace(latitude=1.5, longitude=2.5),
    )
    with patch("geoip2.database.Reader", return_value=reader) as constructor:
        mapper = GeoIPMapper()
    constructor.assert_called_once_with(str(database))
    result = mapper.lookup("8.8.8.8")
    assert result["country"] == "Test Country"
    assert result["latitude"] == "1.5"
    mapper.close()
    reader.close.assert_called_once()
