"""Deterministic rule-based threat scoring (sample thresholds: tune them for your own traffic)."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import yaml

LEVEL_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


@dataclass(frozen=True)
class ThreatRules:
    window_minutes: int
    sensitive_ports: frozenset[int]
    high_snort_max_priority: int
    high_min_blocks: int
    high_min_distinct_sensitive_ports: int
    high_kinds: frozenset[str]
    medium_snort_priorities: frozenset[int]
    medium_min_blocks: int
    medium_max_blocks: int
    medium_kinds: frozenset[str]

    @classmethod
    def default(cls) -> "ThreatRules":
        return cls(
            window_minutes=15,
            sensitive_ports=frozenset({22, 23, 445, 3389}),
            high_snort_max_priority=1,
            high_min_blocks=100,
            high_min_distinct_sensitive_ports=3,
            high_kinds=frozenset({"f2b"}),
            medium_snort_priorities=frozenset({2}),
            medium_min_blocks=20,
            medium_max_blocks=99,
            medium_kinds=frozenset({"ssh"}),
        )

    @classmethod
    def from_yaml(cls, path: str | Path | None) -> "ThreatRules":
        if path is None or not Path(path).is_file():
            return cls.default()
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        high = raw.get("high") or {}
        medium = raw.get("medium") or {}
        return cls(
            window_minutes=int(raw.get("window_minutes", 15)),
            sensitive_ports=frozenset(int(p) for p in raw.get("sensitive_ports", [22, 23, 445, 3389])),
            high_snort_max_priority=int(high.get("snort_max_priority", 1)),
            high_min_blocks=int(high.get("min_blocks_15m", 100)),
            high_min_distinct_sensitive_ports=int(high.get("min_distinct_sensitive_ports", 3)),
            high_kinds=frozenset(str(k) for k in high.get("kinds", ["f2b"])),
            medium_snort_priorities=frozenset(int(p) for p in medium.get("snort_priorities", [2])),
            medium_min_blocks=int(medium.get("min_blocks_15m", 20)),
            medium_max_blocks=int(medium.get("max_blocks_15m", 99)),
            medium_kinds=frozenset(str(k) for k in medium.get("kinds", ["ssh"])),
        )

    def classify(
        self,
        *,
        kind: str,
        snort_priority: int | None = None,
        blocks_in_window: int = 1,
        ports_in_window: Iterable[int] = (),
    ) -> str:
        """Return deterministic LOW / MEDIUM / HIGH threat level."""
        distinct_sensitive = len({p for p in ports_in_window if p in self.sensitive_ports})
        if (
            kind in self.high_kinds
            or (kind == "snort" and snort_priority is not None and snort_priority <= self.high_snort_max_priority)
            or blocks_in_window >= self.high_min_blocks
            or distinct_sensitive >= self.high_min_distinct_sensitive_ports
        ):
            return "HIGH"

        if (
            kind in self.medium_kinds
            or (kind == "snort" and snort_priority is not None and snort_priority in self.medium_snort_priorities)
            or self.medium_min_blocks <= blocks_in_window <= self.medium_max_blocks
        ):
            return "MEDIUM"

        return "LOW"


def max_level(a: str, b: str) -> str:
    return a if LEVEL_ORDER.get(a, 0) >= LEVEL_ORDER.get(b, 0) else b
