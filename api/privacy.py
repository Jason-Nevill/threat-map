"""Server-side privacy redaction and prefix masking for Threat Map API responses."""
from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Mapping

_IPV4_MASKED_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.[xX]$")
_TRUTHY = frozenset({"1", "true", "yes", "on"})

MASKED_HOUSE_TARGET: dict[str, Any] = {
    "label": "US edge (masked)",
    "lat": 39.8283,
    "lon": -98.5795,
}
MASKED_VPS_TARGET: dict[str, Any] = {
    "label": "Cloud edge (masked)",
    "lat": 39.0,
    "lon": -114.0,
}


def is_privacy_enforced(environ: Mapping[str, str] | None = None) -> bool:
    """Return True when THREAT_MAP_ENFORCE_PRIVACY forces server-side redaction."""
    env = os.environ if environ is None else environ
    return str(env.get("THREAT_MAP_ENFORCE_PRIVACY", "")).strip().lower() in _TRUTHY


def effective_privacy(requested: bool, environ: Mapping[str, str] | None = None) -> bool:
    """Resolve effective privacy mode: enforced env override cannot be bypassed."""
    return True if is_privacy_enforced(environ) else bool(requested)


def parse_masked_prefix(raw: str) -> tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse an IP address or canonical masked prefix (a.b.c.x / v6::x) into (canonical_masked, network)."""
    if not isinstance(raw, str):
        raise ValueError("invalid IP address or masked prefix")
    s = raw.strip()
    if not s:
        raise ValueError("invalid IP address or masked prefix")

    m4 = _IPV4_MASKED_RE.match(s)
    if m4:
        try:
            net = ipaddress.IPv4Network(f"{m4.group(1)}.{m4.group(2)}.{m4.group(3)}.0/24", strict=True)
        except ValueError as exc:
            raise ValueError("invalid IP address or masked prefix") from exc
        octets = str(net.network_address).split(".")
        return f"{octets[0]}.{octets[1]}.{octets[2]}.x", net

    if s.endswith(("::x", "::X")):
        base = s[:-1]
        try:
            net6 = ipaddress.IPv6Network(f"{base}/48", strict=True)
        except ValueError as exc:
            raise ValueError("invalid IP address or masked prefix") from exc
        prefix = net6.network_address.compressed
        if not prefix.endswith("::"):
            prefix += "::"
        return f"{prefix}x", net6

    try:
        addr = ipaddress.ip_address(s)
    except ValueError as exc:
        raise ValueError("invalid IP address or masked prefix") from exc

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if isinstance(addr, ipaddress.IPv4Address):
        net4 = ipaddress.IPv4Network((addr, 24), strict=False)
        octets = str(net4.network_address).split(".")
        return f"{octets[0]}.{octets[1]}.{octets[2]}.x", net4

    net6 = ipaddress.IPv6Network((addr, 48), strict=False)
    prefix = net6.network_address.compressed
    if not prefix.endswith("::"):
        prefix += "::"
    return f"{prefix}x", net6


def mask_ip_address(raw_ip: Any) -> str:
    """Mask only the last octet for IPv4 (a.b.c.x) or /48 host bits for IPv6 (p1:p2:p3::x)."""
    if raw_ip is None:
        return "unknown"
    s = str(raw_ip).strip()
    if not s:
        return "unknown"
    try:
        masked, _ = parse_masked_prefix(s)
        return masked
    except ValueError:
        return "unknown"


def coarse_coord(val: Any) -> float | None:
    """Coarsen a latitude/longitude coordinate to integer degrees for privacy mode."""
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if num != num:  # NaN guard
        return None
    return round(num, 0)


def redact_config(cfg: dict[str, Any], *, privacy: bool, enforced: bool) -> dict[str, Any]:
    """Return a copy of /api/config with privacy flags and masked target locations when privacy is active."""
    out = dict(cfg)
    out["privacy"] = bool(privacy)
    out["privacy_enforced"] = bool(enforced)
    if privacy:
        out["targets"] = {
            "house": dict(MASKED_HOUSE_TARGET),
            "vps": dict(MASKED_VPS_TARGET),
        }
    return out


def redact_live_event(ev: dict[str, Any]) -> dict[str, Any]:
    """Redact attacker IP (last octet), fine GeoIP fields, and coordinates in a live event."""
    out = dict(ev)
    out["src_ip"] = mask_ip_address(ev.get("src_ip"))
    out["city"] = None
    out["asn"] = None
    out["org"] = None
    out["lat"] = coarse_coord(ev.get("lat"))
    out["lon"] = coarse_coord(ev.get("lon"))
    return out


def redact_ip_detail(detail: dict[str, Any]) -> dict[str, Any]:
    """Redact an IP detail dictionary for server-side privacy mode."""
    out = dict(detail)
    out["ip"] = mask_ip_address(detail.get("ip"))
    out["city"] = None
    out["asn"] = None
    out["org"] = None
    out["lat"] = coarse_coord(detail.get("lat"))
    out["lon"] = coarse_coord(detail.get("lon"))
    out["abuseipdb_url"] = None
    out["privacy"] = True
    return out
