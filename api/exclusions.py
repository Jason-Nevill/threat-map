"""Exclusion filtering for own networks, Tailscale/WireGuard, VPN exits, and allowlists."""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Iterable, Optional

import yaml

from .parsers import normalize_ip

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ExclusionFilter:
    """Rejects private/loopback/link-local/reserved/unparseable IPs and configured own/VPN/allowlist CIDRs before storage."""

    def __init__(self, entries: Iterable[str] = ()) -> None:
        self.networks: list[IPNetwork] = []
        for raw in entries:
            item = str(raw).strip()
            if not item:
                continue
            try:
                net = ipaddress.ip_network(item, strict=False)
            except ValueError:
                continue
            self.networks.append(net)

    @classmethod
    def from_config(
        cls,
        yaml_path: str | Path | None = None,
        extra_env_vars: tuple[str, ...] = ("OWN_PUBLIC_IPS", "VPN_EXIT_IPS"),
    ) -> "ExclusionFilter":
        entries: list[str] = []
        if yaml_path is not None and Path(yaml_path).is_file():
            data = yaml.safe_load(Path(yaml_path).read_text(encoding="utf-8")) or {}
            for key in ("cidrs", "wireguard_cidrs", "own_public_ips", "vpn_exit_ips", "manual_allowlist"):
                vals = data.get(key) or []
                if isinstance(vals, list):
                    entries.extend(str(v).strip() for v in vals if str(v).strip())
        for env_key in extra_env_vars:
            raw_env = os.environ.get(env_key, "")
            if raw_env:
                entries.extend(part.strip() for part in raw_env.split(",") if part.strip())
        return cls(entries)

    def is_excluded(self, raw_ip: Optional[str]) -> bool:
        """True if IP is invalid, private/loopback/tunnel, or matches own/VPN/allowlist ranges."""
        canonical = normalize_ip(raw_ip or "")
        if not canonical:
            return True
        addr = ipaddress.ip_address(canonical)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
            return True
        return any(addr.version == net.version and addr in net for net in self.networks)
