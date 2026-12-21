"""Safe outbound HTTP helper for upstream vulnerability intelligence feeds.

Enforces HTTPS/SSRF validation, response size bounds, safe timeouts,
jittered exponential backoff for transient errors, Retry-After handling,
and zero secret logging.
"""
import email.utils
import ipaddress
import json
import logging
import random
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

import httpx
import httpcore

from app.core.config import settings

logger = logging.getLogger(__name__)

_ORIGINAL_HTTPX_CLIENT = httpx.Client
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_DISALLOWED_HOSTNAMES = frozenset({
    "localhost",
    "127.0.0.1",
    "::1",
    "0.0.0.0",  # nosec B104 (SSRF denylist entry, not a socket bind)
    "::",
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
})


def assert_public_ip_address(raw_ip: str) -> str:
    """Validate that an IP address is globally routable (blocks private, loopback, link-local, CGNAT, unspecified, mapped)."""
    ip = ipaddress.ip_address(str(raw_ip).strip().split("%", 1)[0])
    target_ip = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None else ip
    if (
        target_ip.is_private
        or target_ip.is_loopback
        or target_ip.is_link_local
        or target_ip.is_multicast
        or target_ip.is_reserved
        or target_ip.is_unspecified
        or (isinstance(target_ip, ipaddress.IPv4Address) and target_ip in _CGNAT_NETWORK)
    ):
        raise ValueError(f"Blocked non-public IP '{raw_ip}' in upstream URL")
    return str(target_ip)


def resolve_and_validate_host_ips(host: str, port: int = 443) -> list[str]:
    """Resolve host once via DNS and verify EVERY returned address is globally routable."""
    import socket

    clean_host = (host or "").strip().lower().rstrip(".")
    if not clean_host or clean_host in _DISALLOWED_HOSTNAMES or clean_host.endswith(".localhost"):
        raise ValueError(f"Blocked disallowed host '{host}' in upstream URL")

    # Literal IP fast-path (no DNS query)
    try:
        return [assert_public_ip_address(clean_host)]
    except ValueError as exc:
        if "Blocked" in str(exc):
            raise

    infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError(f"Blocked unresolved host '{host}' in upstream URL")
    validated: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = assert_public_ip_address(sockaddr[0])
        if ip_str not in validated:
            validated.append(ip_str)
    if not validated:
        raise ValueError(f"Blocked unresolved host '{host}' in upstream URL")
    return validated


class _PinnedSSRFNetworkBackend(httpcore.SyncBackend):
    """Connection-level DNS-rebinding-resistant backend: resolves once, validates ALL IPs, connects TCP to pinned IP.

    TLS SNI (`server_hostname`) and HTTP `Host` header continue to carry the original hostname via httpcore.
    """

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        try:
            validated_ips = resolve_and_validate_host_ips(host, port)
        except Exception as exc:
            raise httpcore.ConnectError(f"Blocked upstream connection ({exc})") from exc
        pinned_ip = validated_ips[0]
        return super().connect_tcp(
            pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


def create_pinned_http_transport() -> httpx.HTTPTransport:
    """Create an httpx transport whose socket backend pins each TCP connection to a validated public IP."""
    transport = httpx.HTTPTransport(retries=0, trust_env=False)
    transport._pool._network_backend = _PinnedSSRFNetworkBackend()
    return transport


def create_pinned_http_client(*, timeout: Any = 5.0, follow_redirects: bool = False) -> httpx.Client:
    """Return an httpx.Client using connection-level SSRF IP pinning when httpx.Client is unmocked."""
    client_kwargs: Dict[str, Any] = {"timeout": timeout, "follow_redirects": False}
    if httpx.Client is _ORIGINAL_HTTPX_CLIENT:
        client_kwargs["transport"] = create_pinned_http_transport()
        client_kwargs["trust_env"] = False
    return httpx.Client(**client_kwargs)


def validate_intelligence_url(url: str) -> str:
    """Ensure upstream intelligence URL uses HTTPS and does not target disallowed hosts or non-public literal IPs.

    Note: Hostname DNS resolution and IP pinning occur authoritatively at socket connect time inside
    `_PinnedSSRFNetworkBackend.connect_tcp()` to eliminate TOCTOU DNS-rebinding races (ISS-42).
    """
    if not url or not isinstance(url, str):
        raise ValueError("Empty upstream intelligence URL")
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        raise ValueError(f"Unsupported scheme '{scheme}' for upstream intelligence URL (https required)")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Upstream URL missing hostname")
    if host in _DISALLOWED_HOSTNAMES or host.endswith(".localhost"):
        raise ValueError(f"Blocked disallowed host '{host}' in upstream URL")
    try:
        assert_public_ip_address(host)
    except ValueError as exc:
        if "Blocked" in str(exc):
            raise
    return url.strip()


def parse_upstream_timestamp(raw: Optional[str]) -> Optional[datetime]:
    """Parse ISO-8601 timestamp or YYYY-MM-DD date string to naive UTC datetime cleanly."""
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val:
        return None
    if val.endswith("Z"):
        val = val[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(val)
    except ValueError:
        try:
            dt = datetime.strptime(val[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _parse_retry_after(raw: Optional[str]) -> Optional[float]:
    if not raw:
        return None
    val = raw.strip()
    try:
        return max(0.0, float(val))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
    except Exception:
        return None


def _parse_rate_limit_info(headers: Any) -> Tuple[bool, Optional[float]]:
    """Inspect Retry-After and X-RateLimit-* headers to detect rate-limiting vs auth failures."""
    if not headers:
        return False, None
    ra = _parse_retry_after(headers.get("Retry-After"))
    if ra is not None:
        return True, ra
    rem = str(headers.get("X-RateLimit-Remaining") or "").strip()
    if rem == "0":
        reset_raw = str(headers.get("X-RateLimit-Reset") or "").strip()
        if reset_raw:
            try:
                wait_s = max(0.0, float(reset_raw) - time.time())
                return True, wait_s
            except ValueError:
                pass
        return True, None
    return False, None


def fetch_json_with_retries(
    method: str,
    url: str,
    *,
    json_body: Optional[Dict[str, Any]] = None,
    params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout_seconds: float = 5.0,
    total_timeout_budget: Optional[float] = None,
    max_retries: int = 2,
    backoff_seconds: float = 0.25,
    max_retry_wait_seconds: float = 5.0,
) -> Tuple[Optional[Any], Optional[str], Optional[int]]:
    """Execute bounded HTTPS JSON request with SSRF guard, size limit, and jittered retries.

    Returns (parsed_json_or_none, safe_error_message_or_none, status_code_or_none).
    Never logs headers, API keys, or secrets, and never exceeds total_timeout_budget across retries.
    """
    safe_url = validate_intelligence_url(url)
    max_bytes = int(getattr(settings, "INTELLIGENCE_MAX_RESPONSE_BYTES", 25 * 1024 * 1024))
    deadline = (
        time.monotonic() + float(total_timeout_budget)
        if (total_timeout_budget is not None and float(total_timeout_budget) > 0)
        else None
    )

    def _remaining_budget() -> Optional[float]:
        if deadline is None:
            return None
        return max(0.0, deadline - time.monotonic())

    req_headers = {"Accept": "application/json", "User-Agent": "SupplyChainSentinel/1.6"}
    if headers:
        req_headers.update(headers)

    for attempt in range(max_retries + 1):
        rem_budget = _remaining_budget()
        if rem_budget is not None and rem_budget <= 0.05:
            return None, f"Upstream timeout budget exhausted ({safe_url.split('/')[2]})", None
        attempt_timeout = min(float(timeout_seconds), rem_budget) if rem_budget is not None else float(timeout_seconds)
        timeout = httpx.Timeout(attempt_timeout, connect=min(5.0, attempt_timeout))

        try:
            with create_pinned_http_client(timeout=timeout, follow_redirects=False) as client:
                if method.upper() == "POST":
                    res = client.post(safe_url, json=json_body, params=params, headers=req_headers)
                else:
                    res = client.get(safe_url, params=params, headers=req_headers)
        except httpx.TimeoutException:
            err = f"Upstream request timed out after {attempt_timeout:.2f}s ({safe_url.split('/')[2]})"
            rem_after = _remaining_budget()
            if attempt < max_retries:
                delay = min(max_retry_wait_seconds, backoff_seconds * (2 ** attempt) * random.uniform(0.75, 1.25))
                if rem_after is not None and delay >= max(0.0, rem_after - 0.05):
                    return None, err, None
                if delay > 0:
                    time.sleep(delay)
                continue
            return None, err, None
        except httpx.RequestError as exc:
            if "Blocked upstream connection" in str(exc):
                return None, str(exc), None
            err = f"Upstream network error ({type(exc).__name__})"
            rem_after = _remaining_budget()
            if attempt < max_retries:
                delay = min(max_retry_wait_seconds, backoff_seconds * (2 ** attempt) * random.uniform(0.75, 1.25))
                if rem_after is not None and delay >= max(0.0, rem_after - 0.05):
                    return None, err, None
                if delay > 0:
                    time.sleep(delay)
                continue
            return None, err, None
        except Exception as exc:
            return None, f"Upstream client error ({type(exc).__name__})", None

        status = res.status_code
        if status == 200:
            if res.content and len(res.content) > max_bytes:
                return None, f"Upstream response exceeded size limit ({len(res.content)} bytes)", status
            try:
                return res.json(), None, status
            except (ValueError, json.JSONDecodeError):
                return None, "Upstream returned malformed JSON body", status

        if status in (401, 403):
            is_rl, rl_wait = _parse_rate_limit_info(res.headers)
            if status == 403 and is_rl:
                rem_after = _remaining_budget()
                if rl_wait is not None and (
                    rl_wait > 15.0
                    or rl_wait > max_retry_wait_seconds
                    or (rem_after is not None and rl_wait >= max(0.0, rem_after - 0.05))
                ):
                    return None, f"Upstream rate limited (HTTP 403; retry wait {rl_wait:.0f}s exceeds budget)", status
                if attempt < max_retries:
                    delay = rl_wait if rl_wait is not None else min(max_retry_wait_seconds, backoff_seconds * (2 ** attempt))
                    if rem_after is not None and delay >= max(0.0, rem_after - 0.05):
                        return None, "Upstream rate limited (HTTP 403; timeout budget exhausted)", status
                    if delay > 0:
                        time.sleep(delay)
                    continue
                return None, "Upstream rate limited (HTTP 403)", status
            return None, f"Upstream authentication or permission failure (HTTP {status})", status

        if status == 429 or 500 <= status < 600:
            _, ra = _parse_rate_limit_info(res.headers)
            rem_after = _remaining_budget()
            if ra is not None and (
                ra > 15.0
                or ra > max_retry_wait_seconds
                or (rem_after is not None and ra >= max(0.0, rem_after - 0.05))
            ):
                return None, f"Upstream rate limited (HTTP {status}; Retry-After={ra:.0f}s exceeds budget)", status
            if attempt < max_retries:
                delay = (backoff_seconds * (2 ** attempt)) * random.uniform(0.75, 1.25)
                if ra is not None:
                    delay = max(delay, ra)
                delay = min(delay, max_retry_wait_seconds)
                if rem_after is not None and delay >= max(0.0, rem_after - 0.05):
                    return None, f"Upstream unavailable (HTTP {status}; timeout budget exhausted)", status
                if delay > 0:
                    time.sleep(delay)
                continue
            return None, f"Upstream unavailable (HTTP {status})", status

        return None, f"Upstream returned HTTP {status}", status

    return None, "Upstream request exhausted retries", None
