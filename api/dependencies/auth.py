"""
API authentication dependency for Vervet.
Provides API key-based authentication for sensitive endpoints.
"""
import re
from ipaddress import IPv6Address, ip_address

from fastapi import HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader
from typing import Annotated

from api.config import settings

# API key header configuration
api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="API key for authentication. Set via VERVET_API_KEY environment variable.",
)


_FORWARDED_HEADERS = (
    "X-Forwarded-For", "Forwarded", "X-Real-IP", "CF-Connecting-IP",
    "True-Client-IP", "X-Client-IP", "X-Original-Forwarded-For", "Via",
)
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_HOST_HEADER = re.compile(r"(?:\[([0-9a-f:.]*:[0-9a-f:.]+)\]|([a-z0-9_.-]+))(?::[0-9]+)?")


def _has_allowed_host(request: Request) -> bool:
    hosts = request.headers.getlist("host")
    if len(hosts) != 1:
        return False
    match = _HOST_HEADER.fullmatch(hosts[0].lower())
    if match is None:
        return False
    hostname = match[1] or match[2]
    return hostname in _LOOPBACK_HOSTS or hostname in {
        entry.strip().lower().removeprefix("[").removesuffix("]")
        for entry in settings.allowed_hosts.split(",")
    }


def _is_direct_loopback(request: Request) -> bool:
    if request.client is None or any(header in request.headers for header in _FORWARDED_HEADERS):
        return False
    try:
        host = ip_address(request.client.host)
    except ValueError:
        return False
    if isinstance(host, IPv6Address) and host.ipv4_mapped is not None:
        return host.ipv4_mapped.is_loopback
    return host.is_loopback


async def api_key_auth(
    request: Request,
    api_key: Annotated[str | None, Security(api_key_header)]
) -> str:
    """
    Validate API key from request header.

    Without a configured key, allow direct loopback requests or an explicit
    insecure override. Return 401 for a missing or invalid configured key and
    403 for a rejected request in no-key mode.
    """
    # Only unkeyed requests need Host validation. Keyed requests require a
    # credential that a site using DNS rebinding cannot supply.
    if not settings.api_key:
        if not _has_allowed_host(request):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Host is not allowed. Set VERVET_API_KEY or configure VERVET_ALLOWED_HOSTS.",
            )
        if settings.allow_insecure or _is_direct_loopback(request):
            return "dev-mode"
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Without an API key, access is limited to direct loopback requests. "
                "Set VERVET_API_KEY or set VERVET_ALLOW_INSECURE=true to accept the risk."
            ),
        )
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API key. Provide X-API-Key header.",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    # Validate API key (constant-time comparison to prevent timing attacks)
    if not _secure_compare(api_key, settings.api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    return api_key


def _secure_compare(a: str, b: str) -> bool:
    """
    Constant-time string comparison to prevent timing attacks.

    Args:
        a: First string
        b: Second string

    Returns:
        True if strings are equal
    """
    import hmac
    return hmac.compare_digest(a.encode(), b.encode())
