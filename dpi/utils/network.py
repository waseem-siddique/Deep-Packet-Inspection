import ipaddress


def is_loopback_host(host):
    """Return whether a bind host is local-only."""
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except (ValueError, TypeError):
        return False
