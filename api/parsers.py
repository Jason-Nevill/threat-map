"""Log line parsers for pfSense (filterlog v4/v6, Snort) and VPS (nftables/ufw, fail2ban, sshd)."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, replace
from typing import Iterable, Optional

DEFAULT_WAN_INTERFACES = ("igc0", "em0", "vtnet0", "wan")
MIN_VALID_TS_SEC = 0
MAX_VALID_TS_SEC = 4_102_444_800  # 2100-01-01T00:00:00Z (safely inside SQLite signed 64-bit integer range)


def parse_loki_timestamp(raw_ts: object) -> Optional[tuple[int, Optional[int]]]:
    """Parse Loki nanosecond or second timestamp into (ts_sec, ts_ns), rejecting out-of-range values."""
    if isinstance(raw_ts, bool):
        return None
    try:
        ts_val = int(raw_ts)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if ts_val < MIN_VALID_TS_SEC:
        return None
    if ts_val > 10_000_000_000:
        ts_sec = ts_val // 1_000_000_000
        if ts_sec > MAX_VALID_TS_SEC:
            return None
        return ts_sec, ts_val
    if ts_val > MAX_VALID_TS_SEC:
        return None
    return ts_val, None

_FILTERLOG_BODY_RE = re.compile(r"filterlog(?:\[\d+\])?:\s*(.+)$")
_SNORT_RE = re.compile(
    r"snort(?:\[\d+\])?:\s*"
    r"(?:\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s*)?"
    r"(?P<msg>.*?)\s*"
    r"(?:\[Classification:\s*(?P<classification>[^\]]*)\]\s*)?"
    r"\[Priority:\s*(?P<priority>\d+)\]\s*"
    r"\{(?P<proto>[^}]+)\}\s*"
    r"(?P<src>\[?[0-9A-Fa-f:.]+\]?(?::\d+)?)\s*->\s*"
    r"(?P<dst>\[?[0-9A-Fa-f:.]+\]?(?::\d+)?)"
)
_KV_SRC_RE = re.compile(r"\bSRC=([0-9A-Fa-f:.]+)\b")
_KV_SPT_RE = re.compile(r"\bSPT=(\d+)\b")
_KV_DPT_RE = re.compile(r"\bDPT=(\d+)\b")
_KV_PROTO_RE = re.compile(r"\bPROTO=([A-Za-z0-9_-]+)\b")
_F2B_BAN_RE = re.compile(r"\bNOTICE\s+\[(?P<jail>[^\]]+)\]\s+Ban\s+(?P<ip>[0-9A-Fa-f:.]+)\b")
_SSHD_FAIL_RE = re.compile(
    r"sshd(?:\[\d+\])?:.*?(?:Failed password for (?:invalid user )?\S+|Invalid user \S+)\s+from\s+(?P<ip>[0-9A-Fa-f:.]+)(?:\s+port\s+(?P<port>\d+))?"
)


@dataclass(frozen=True)
class ParsedEvent:
    ts: int
    source: str       # "house" or "vps"
    kind: str         # "block", "snort", "f2b", "ssh"
    src_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    proto: Optional[str]
    snort_sid: Optional[int] = None
    snort_msg: Optional[str] = None
    snort_classification: Optional[str] = None
    snort_priority: Optional[int] = None
    ts_ns: Optional[int] = None


def normalize_ip(raw: str) -> Optional[str]:
    """Return canonical IP string (unwrapping IPv4-mapped IPv6), or None if invalid."""
    if not raw or not isinstance(raw, str):
        return None
    candidate = raw.strip().strip("[]")
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return str(addr)


def _parse_port(raw: Optional[str]) -> Optional[int]:
    if raw is None or raw == "":
        return None
    try:
        port = int(raw)
    except ValueError:
        return None
    return port if 0 <= port <= 65535 else None


def _split_host_port(endpoint: str) -> tuple[Optional[str], Optional[int]]:
    ep = endpoint.strip()
    if ep.startswith("["):
        end = ep.find("]")
        if end == -1:
            return None, None
        ip_part = ep[1:end]
        rest = ep[end + 1 :]
        port = _parse_port(rest[1:]) if rest.startswith(":") else None
        return normalize_ip(ip_part), port
    if ep.count(":") == 1:
        ip_part, port_part = ep.split(":", 1)
        return normalize_ip(ip_part), _parse_port(port_part)
    # Bare IPv4 or IPv6 without port
    return normalize_ip(ep), None


_PROTO_NUM_MAP = {"1": "icmp", "6": "tcp", "17": "udp", "58": "icmpv6"}


def _resolve_v6_proto(field12: str, field13: str) -> str:
    """Resolve IPv6 protocol text across both Netgate pfSense order (protoname,protoid) and numeric-first variants (protoid,protoname)."""
    f12 = field12.strip().lower()
    f13 = field13.strip().lower()
    if f12.isdigit():
        if f13 and not f13.isdigit():
            return f13
        return _PROTO_NUM_MAP.get(f12, f12)
    if f12:
        return f12
    if f13:
        return _PROTO_NUM_MAP.get(f13, f13)
    return ""


def parse_filterlog(line: str, ts: int, wan_interfaces: Iterable[str] = DEFAULT_WAN_INTERFACES) -> Optional[ParsedEvent]:
    """Parse a pfSense filterlog CSV syslog line (IPv4 and IPv6). Keeps ONLY WAN action=block."""
    m = _FILTERLOG_BODY_RE.search(line)
    csv_text = m.group(1) if m else line.strip()
    fields = [f.strip() for f in csv_text.split(",")]
    if len(fields) < 17:
        return None

    real_iface = fields[4].lower()
    action = fields[6].lower()
    direction = fields[7].lower()
    ip_version = fields[8]

    allowed_ifaces = {i.strip().lower() for i in wan_interfaces if i.strip()}
    if action != "block" or direction != "in" or (allowed_ifaces and real_iface not in allowed_ifaces):
        return None

    if ip_version == "4":
        if len(fields) < 20:
            return None
        proto_text = fields[16].lower() or _PROTO_NUM_MAP.get(fields[15].strip(), "")
        src_ip = normalize_ip(fields[18])
        if not src_ip:
            return None
        src_port = _parse_port(fields[20]) if proto_text in ("tcp", "udp") and len(fields) > 20 else None
        dst_port = _parse_port(fields[21]) if proto_text in ("tcp", "udp") and len(fields) > 21 else None
        return ParsedEvent(
            ts=ts,
            source="house",
            kind="block",
            src_ip=src_ip,
            src_port=src_port,
            dst_port=dst_port,
            proto=proto_text or None,
        )

    if ip_version == "6":
        if len(fields) < 17:
            return None
        proto_text = _resolve_v6_proto(fields[12], fields[13] if len(fields) > 13 else "")
        src_ip = normalize_ip(fields[15])
        if not src_ip:
            return None
        src_port = _parse_port(fields[17]) if proto_text in ("tcp", "udp") and len(fields) > 17 else None
        dst_port = _parse_port(fields[18]) if proto_text in ("tcp", "udp") and len(fields) > 18 else None
        return ParsedEvent(
            ts=ts,
            source="house",
            kind="block",
            src_ip=src_ip,
            src_port=src_port,
            dst_port=dst_port,
            proto=proto_text or None,
        )

    return None


def parse_snort(line: str, ts: int, source: str = "house") -> Optional[ParsedEvent]:
    """Parse a pfSense Snort syslog alert into a ParsedEvent."""
    m = _SNORT_RE.search(line)
    if not m:
        return None
    src_ip, src_port = _split_host_port(m.group("src"))
    if not src_ip:
        return None
    _, dst_port = _split_host_port(m.group("dst"))
    sid_raw = m.group("sid")
    sid = int(sid_raw) if sid_raw else None
    prio = int(m.group("priority"))
    classification = (m.group("classification") or "").strip() or None
    msg = m.group("msg").strip() or None
    proto = m.group("proto").strip().lower() or None
    return ParsedEvent(
        ts=ts,
        source=source,
        kind="snort",
        src_ip=src_ip,
        src_port=src_port,
        dst_port=dst_port,
        proto=proto,
        snort_sid=sid,
        snort_msg=msg,
        snort_classification=classification,
        snort_priority=prio,
    )


def parse_vps_line(line: str, ts: int) -> Optional[ParsedEvent]:
    """Parse VPS nftables/ufw kernel drop, fail2ban Ban, or sshd auth failure lines."""
    f2b = _F2B_BAN_RE.search(line)
    if f2b:
        ip = normalize_ip(f2b.group("ip"))
        if not ip:
            return None
        jail = f2b.group("jail").strip()
        dst_port = 22 if "ssh" in jail.lower() else None
        return ParsedEvent(
            ts=ts,
            source="vps",
            kind="f2b",
            src_ip=ip,
            src_port=None,
            dst_port=dst_port,
            proto="tcp" if dst_port else None,
        )

    sshd = _SSHD_FAIL_RE.search(line)
    if sshd:
        ip = normalize_ip(sshd.group("ip"))
        if not ip:
            return None
        return ParsedEvent(
            ts=ts,
            source="vps",
            kind="ssh",
            src_ip=ip,
            src_port=_parse_port(sshd.group("port")),
            dst_port=22,
            proto="tcp",
        )

    if any(tok in line for tok in ("UFW BLOCK", "NFT_DROP", "nftables", "BLOCK", "DROP")):
        src_m = _KV_SRC_RE.search(line)
        if not src_m:
            return None
        ip = normalize_ip(src_m.group(1))
        if not ip:
            return None
        spt_m = _KV_SPT_RE.search(line)
        dpt_m = _KV_DPT_RE.search(line)
        proto_m = _KV_PROTO_RE.search(line)
        return ParsedEvent(
            ts=ts,
            source="vps",
            kind="block",
            src_ip=ip,
            src_port=_parse_port(spt_m.group(1)) if spt_m else None,
            dst_port=_parse_port(dpt_m.group(1)) if dpt_m else None,
            proto=proto_m.group(1).lower() if proto_m else None,
        )

    return None


def parse_log_entry(
    line: str,
    ts: int,
    source: str,
    stream: str = "",
    wan_interfaces: Iterable[str] = DEFAULT_WAN_INTERFACES,
    ts_ns: Optional[int] = None,
) -> Optional[ParsedEvent]:
    """Dispatch a raw Loki log line according to stream/source labels."""
    ev: Optional[ParsedEvent] = None
    if source == "house":
        if stream == "snort" or ("snort" in line and "[Priority:" in line):
            ev = parse_snort(line, ts, source="house")
        else:
            ev = parse_filterlog(line, ts, wan_interfaces=wan_interfaces)
    elif source == "vps":
        ev = parse_vps_line(line, ts)
    if ev is not None and ts_ns is not None:
        return replace(ev, ts_ns=ts_ns)
    return ev
