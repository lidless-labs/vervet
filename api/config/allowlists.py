"""
Allowlists for filtering known-good periodic traffic.
These prevent false positives in beacon detection.
"""
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Set


def _normalize_ip(value: str) -> IPv4Address | IPv6Address | str:
    try:
        address = ip_address(value)
    except ValueError:
        return value
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


class BeaconAllowlist:
    """
    Manages allowlists for beacon detection.
    Filters out known-good periodic traffic that shouldn't be flagged as beaconing.
    """

    # Common DNS resolvers (Google, Cloudflare, Quad9, OpenDNS)
    DNS_RESOLVERS: set[IPv4Address | IPv6Address | str] = {ip_address(value) for value in (
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        "2620:fe::fe",
        "2620:fe::9",
        "2620:119:35::35",
        "2620:119:53::53",
    )}

    # Common NTP servers
    NTP_SERVERS: Set[str] = {
        "time.google.com",
        "time.cloudflare.com",
        "pool.ntp.org",
        "time.windows.com",
        "time.apple.com",
        "time.nist.gov",
    }

    # Common NTP server IPs (pool.ntp.org rotates, but these are common)
    NTP_SERVER_IPS: set[IPv4Address | IPv6Address | str] = {ip_address(value) for value in (
        "216.229.0.179",  # NIST time servers
        "132.163.97.1",
        "132.163.97.2",
        "129.6.15.28",
        "129.6.15.29",
    )}

    # Well-known services that beacon legitimately
    KNOWN_PERIODIC_SERVICES: Set[str] = {
        "ntp",
        "dns",
    }

    # Ports for known periodic services
    KNOWN_PERIODIC_PORTS: Set[int] = {
        53,   # DNS
        123,  # NTP
    }

    @classmethod
    def is_allowed_dst(cls, dst_ip: str, dst_port: int, service: str = None) -> bool:
        """
        Check if a destination should be filtered out (allowed).

        Args:
            dst_ip: Destination IP address
            dst_port: Destination port
            service: Optional service name

        Returns:
            True if this destination should be filtered out (is known-good)
        """
        address = _normalize_ip(dst_ip)
        if address in cls.DNS_RESOLVERS or address in cls.NTP_SERVER_IPS:
            return True
        if isinstance(address, str):
            return False
        # The DNS analyzer handles tunnelling over DNS identified by Zeek.
        if (service or "").lower() in cls.KNOWN_PERIODIC_SERVICES:
            return True
        return dst_port in cls.KNOWN_PERIODIC_PORTS and (not address.is_global or address.is_multicast)

    @classmethod
    def is_allowed_pair(cls, src_ip: str, dst_ip: str, dst_port: int, service: str = None) -> bool:
        """
        Check if a specific src->dst pair should be filtered.

        Args:
            src_ip: Source IP address
            dst_ip: Destination IP address
            dst_port: Destination port
            service: Optional service name

        Returns:
            True if this pair should be filtered out
        """
        # Use the destination check for now
        # Can be extended with src_ip specific rules if needed
        return cls.is_allowed_dst(dst_ip, dst_port, service)

    @classmethod
    def add_custom_allowlist_ip(cls, ip: str, list_type: str = "dns"):
        """
        Add a custom IP to an allowlist.

        Args:
            ip: IP address to add
            list_type: Type of list ("dns", "ntp", or "custom")
        """
        if list_type == "dns":
            cls.DNS_RESOLVERS.add(_normalize_ip(ip))
        elif list_type == "ntp":
            cls.NTP_SERVER_IPS.add(_normalize_ip(ip))
        else:
            # Could extend with custom allowlist in the future
            pass

    @classmethod
    def remove_custom_allowlist_ip(cls, ip: str):
        """
        Remove a custom IP from all allowlists.

        Args:
            ip: IP address to remove
        """
        address = _normalize_ip(ip)
        cls.DNS_RESOLVERS.discard(address)
        cls.NTP_SERVER_IPS.discard(address)
