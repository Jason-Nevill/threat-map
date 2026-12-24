"""SQLite schema, deduplicated ingestion, and read-only query helpers for Threat Map."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable, Optional

from .exclusions import ExclusionFilter
from .geoip import GeoInfo, GeoLookup
from .parsers import ParsedEvent, normalize_ip
from .privacy import coarse_coord, mask_ip_address, parse_masked_prefix
from .rules import ThreatRules, max_level

DEFAULT_RETENTION_SECONDS = 14 * 86400
DEFAULT_IP_CACHE_TTL_SECONDS = 30 * 86400
MAX_PRIVACY_TOP_SCAN_IPS = 10_000

_LOCKS_GUARD = threading.Lock()
_CONN_LOCKS: dict[int, threading.RLock] = {}


def get_conn_lock(conn: sqlite3.Connection) -> threading.RLock:
    key = id(conn)
    with _LOCKS_GUARD:
        lock = _CONN_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _CONN_LOCKS[key] = lock
        return lock


@contextmanager
def _with_lock(conn: sqlite3.Connection, lock: Optional[threading.RLock] = None):
    active_lock = lock if lock is not None else get_conn_lock(conn)
    with active_lock:
        yield

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe_key TEXT UNIQUE NOT NULL,
    ts INTEGER NOT NULL,
    source TEXT NOT NULL CHECK(source IN ('house', 'vps')),
    kind TEXT NOT NULL CHECK(kind IN ('block', 'snort', 'f2b', 'ssh')),
    src_ip TEXT NOT NULL,
    src_port INTEGER,
    dst_port INTEGER,
    proto TEXT,
    snort_sid INTEGER,
    snort_msg TEXT,
    level TEXT NOT NULL CHECK(level IN ('LOW', 'MEDIUM', 'HIGH'))
);
CREATE INDEX IF NOT EXISTS idx_events_ts_source ON events(ts DESC, source);
CREATE INDEX IF NOT EXISTS idx_events_ip_source_ts ON events(src_ip, source, ts DESC);

CREATE TABLE IF NOT EXISTS ip_cache (
    ip TEXT PRIMARY KEY,
    country TEXT,
    city TEXT,
    lat REAL,
    lon REAL,
    asn INTEGER,
    org TEXT,
    cached_at INTEGER NOT NULL
);
"""


def event_dedupe_key(ev: ParsedEvent) -> str:
    payload = "|".join([
        str(ev.ts_ns) if ev.ts_ns is not None else str(ev.ts),
        ev.src_ip,
        str(ev.src_port) if ev.src_port is not None else "",
        str(ev.dst_port) if ev.dst_port is not None else "",
        ev.proto or "",
        ev.source,
        ev.kind,
        str(ev.snort_sid) if ev.snort_sid is not None else "",
        ev.snort_msg or "",
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def open_db(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA_SQL)
    get_conn_lock(conn)
    return conn


def close_db(conn: sqlite3.Connection) -> None:
    key = id(conn)
    with _LOCKS_GUARD:
        lock = _CONN_LOCKS.pop(key, None)
    if lock is not None:
        with lock:
            conn.close()
    else:
        conn.close()


def _prune_old_events_locked(
    conn: sqlite3.Connection,
    ts_now: int,
    retention_seconds: int = DEFAULT_RETENTION_SECONDS,
    cache_ttl_seconds: int = DEFAULT_IP_CACHE_TTL_SECONDS,
) -> int:
    if retention_seconds <= 0:
        return 0
    cutoff = ts_now - int(retention_seconds)
    cur = conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
    if cache_ttl_seconds > 0:
        conn.execute("DELETE FROM ip_cache WHERE cached_at < ?", (ts_now - int(cache_ttl_seconds),))
    return int(cur.rowcount or 0)


def prune_old_events(
    conn: sqlite3.Connection,
    retention_seconds: int = DEFAULT_RETENTION_SECONDS,
    now: Optional[int] = None,
    lock: Optional[threading.RLock] = None,
) -> int:
    ts_now = int(now if now is not None else time.time())
    with _with_lock(conn, lock):
        with conn:
            return _prune_old_events_locked(conn, ts_now, retention_seconds=retention_seconds)


def ingest_events(
    conn: sqlite3.Connection,
    events: Iterable[ParsedEvent],
    exclusions: ExclusionFilter,
    rules: ThreatRules,
    geo: Optional[GeoLookup] = None,
    now: Optional[int] = None,
    retention_seconds: int = DEFAULT_RETENTION_SECONDS,
    lock: Optional[threading.RLock] = None,
) -> dict[str, int]:
    """Filter exclusions, enrich GeoLite2 cache, apply deterministic rules, prune expired data, and store deduplicated events."""
    stats = {"received": 0, "excluded": 0, "duplicates": 0, "stored": 0}
    geo_client = geo or GeoLookup()
    ts_now = int(now if now is not None else time.time())
    ordered = sorted(events, key=lambda e: e.ts)
    window_sec = rules.window_minutes * 60

    with _with_lock(conn, lock):
        with conn:
            _prune_old_events_locked(conn, ts_now, retention_seconds=retention_seconds)
            for ev in ordered:
                stats["received"] += 1
                if exclusions.is_excluded(ev.src_ip):
                    stats["excluded"] += 1
                    continue
                dkey = event_dedupe_key(ev)
                exists = conn.execute("SELECT 1 FROM events WHERE dedupe_key = ?", (dkey,)).fetchone()
                if exists is not None:
                    stats["duplicates"] += 1
                    continue

                geo_client.get_or_update(conn, ev.src_ip, now=ts_now)

                w_start = ev.ts - window_sec
                block_count = conn.execute(
                    "SELECT COUNT(*) FROM events WHERE src_ip = ? AND source = ? AND ts >= ? AND ts <= ?",
                    (ev.src_ip, ev.source, w_start, ev.ts),
                ).fetchone()[0]
                port_rows = conn.execute(
                    "SELECT DISTINCT dst_port FROM events WHERE src_ip = ? AND source = ? AND ts >= ? AND ts <= ? AND dst_port IS NOT NULL",
                    (ev.src_ip, ev.source, w_start, ev.ts),
                ).fetchall()
                ports = {int(r[0]) for r in port_rows}
                if ev.dst_port is not None:
                    ports.add(ev.dst_port)
                effective_blocks = int(block_count) + (1 if ev.kind == "block" else 0)
                level = rules.classify(
                    kind=ev.kind,
                    snort_priority=ev.snort_priority,
                    blocks_in_window=effective_blocks,
                    ports_in_window=ports,
                )

                try:
                    conn.execute(
                        """
                        INSERT INTO events(dedupe_key, ts, source, kind, src_ip, src_port, dst_port, proto, snort_sid, snort_msg, level)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (dkey, ev.ts, ev.source, ev.kind, ev.src_ip, ev.src_port, ev.dst_port, ev.proto, ev.snort_sid, ev.snort_msg, level),
                    )
                except sqlite3.IntegrityError:
                    stats["duplicates"] += 1
                    continue
                stats["stored"] += 1

    return stats


def get_live_page(
    conn: sqlite3.Connection,
    *,
    minutes: int = 15,
    source: str = "all",
    now: Optional[int] = None,
    limit: int = 500,
    lock: Optional[threading.RLock] = None,
) -> tuple[list[dict], bool, int]:
    ts_now = int(now if now is not None else time.time())
    cutoff = ts_now - max(1, min(1440, int(minutes))) * 60
    cap = max(1, min(2000, int(limit)))
    base_params: list[object] = [cutoff]
    src_clause = ""
    if source in ("house", "vps"):
        src_clause = "AND e.source = ?"
        base_params.append(source)
    with _with_lock(conn, lock):
        total = int(
            conn.execute(f"SELECT COUNT(*) FROM events e WHERE e.ts >= ? {src_clause}", base_params).fetchone()[0]
        )
        rows = conn.execute(
            f"""
            SELECT
                e.id, e.ts, e.source, e.kind, e.src_ip, e.src_port, e.dst_port, e.proto,
                e.snort_sid, e.snort_msg, e.level,
                c.country, c.city, c.lat, c.lon, c.asn, c.org
            FROM events e
            LEFT JOIN ip_cache c ON c.ip = e.src_ip
            WHERE e.ts >= ? {src_clause}
            ORDER BY e.ts DESC, e.id DESC
            LIMIT ?
            """,
            [*base_params, cap + 1],
        ).fetchall()
    truncated = len(rows) > cap
    picked = list(rows[:cap])
    picked.reverse()  # keep newest events on overflow, replayed chronologically (oldest->newest)
    return [dict(r) for r in picked], truncated, total


def get_live(
    conn: sqlite3.Connection,
    *,
    minutes: int = 15,
    source: str = "all",
    now: Optional[int] = None,
    limit: int = 500,
    lock: Optional[threading.RLock] = None,
) -> list[dict]:
    events, _, _ = get_live_page(conn, minutes=minutes, source=source, now=now, limit=limit, lock=lock)
    return events


def get_top(
    conn: sqlite3.Connection,
    *,
    window: str = "1h",
    by: str = "ip",
    source: str = "all",
    now: Optional[int] = None,
    limit: int = 10,
    privacy: bool = False,
    lock: Optional[threading.RLock] = None,
) -> list[dict]:
    ts_now = int(now if now is not None else time.time())
    secs = 86400 if window == "24h" else 3600
    cutoff = ts_now - secs
    cap = max(1, min(100, int(limit)))
    params: list[object] = [cutoff]
    src_clause = ""
    if source in ("house", "vps"):
        src_clause = "AND e.source = ?"
        params.append(source)

    with _with_lock(conn, lock):
        if by == "ip":
            rank_map = {3: "HIGH", 2: "MEDIUM", 1: "LOW"}
            scan_limit = MAX_PRIVACY_TOP_SCAN_IPS if privacy else cap
            params.append(scan_limit)
            rows = conn.execute(
                f"""
                SELECT
                    e.src_ip AS ip,
                    COUNT(*) AS hits,
                    MAX(e.ts) AS last_seen,
                    MAX(CASE e.level WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END) AS max_rank,
                    COALESCE(c.country, 'Unknown') AS country,
                    COALESCE(c.city, '') AS city,
                    COALESCE(c.org, '') AS org
                FROM events e
                LEFT JOIN ip_cache c ON c.ip = e.src_ip
                WHERE e.ts >= ? {src_clause}
                GROUP BY e.src_ip
                ORDER BY hits DESC, max_rank DESC, last_seen DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
            if not privacy:
                return [
                    {
                        "ip": r["ip"],
                        "hits": int(r["hits"]),
                        "last_seen": int(r["last_seen"]),
                        "level": rank_map.get(int(r["max_rank"]), "LOW"),
                        "country": r["country"],
                        "city": r["city"],
                        "org": r["org"],
                    }
                    for r in rows
                ]

            buckets: dict[str, dict] = {}
            for r in rows:
                masked_ip = mask_ip_address(r["ip"])
                hits = int(r["hits"])
                last_seen = int(r["last_seen"])
                max_rank = int(r["max_rank"])
                country = str(r["country"] or "Unknown")
                bucket = buckets.get(masked_ip)
                if bucket is None:
                    buckets[masked_ip] = {
                        "ip": masked_ip,
                        "hits": hits,
                        "last_seen": last_seen,
                        "max_rank": max_rank,
                        "country_hits": {country: hits},
                    }
                else:
                    bucket["hits"] += hits
                    if last_seen > bucket["last_seen"]:
                        bucket["last_seen"] = last_seen
                    if max_rank > bucket["max_rank"]:
                        bucket["max_rank"] = max_rank
                    ch = bucket["country_hits"]
                    ch[country] = ch.get(country, 0) + hits

            aggregated = []
            for b in buckets.values():
                ch = b["country_hits"]
                known_countries = [(cnt, c) for c, cnt in ch.items() if c != "Unknown"]
                if known_countries:
                    known_countries.sort(key=lambda item: (-item[0], item[1]))
                    chosen_country = known_countries[0][1]
                else:
                    chosen_country = "Unknown"
                aggregated.append(
                    {
                        "ip": b["ip"],
                        "hits": b["hits"],
                        "last_seen": b["last_seen"],
                        "max_rank": b["max_rank"],
                        "level": rank_map.get(b["max_rank"], "LOW"),
                        "country": chosen_country,
                        "city": "",
                        "org": "",
                    }
                )
            aggregated.sort(key=lambda item: (-item["hits"], -item["max_rank"], -item["last_seen"], item["ip"]))
            for item in aggregated:
                item.pop("max_rank", None)
            return aggregated[:cap]

        if by == "country":
            params.append(cap)
            rows = conn.execute(
                f"""
                SELECT COALESCE(c.country, 'Unknown') AS country, COUNT(*) AS hits
                FROM events e
                LEFT JOIN ip_cache c ON c.ip = e.src_ip
                WHERE e.ts >= ? {src_clause}
                GROUP BY COALESCE(c.country, 'Unknown')
                ORDER BY hits DESC, country ASC
                LIMIT ?
                """,
                params,
            ).fetchall()
            return [{"country": r["country"], "hits": int(r["hits"])} for r in rows]

        if by == "port":
            params.append(cap)
            rows = conn.execute(
                f"""
                SELECT e.dst_port AS port, COALESCE(e.proto, 'unknown') AS proto, COUNT(*) AS hits
                FROM events e
                WHERE e.ts >= ? AND e.dst_port IS NOT NULL {src_clause}
                GROUP BY e.dst_port, COALESCE(e.proto, 'unknown')
                ORDER BY hits DESC, e.dst_port ASC
                LIMIT ?
                """,
                params,
            ).fetchall()
            return [{"port": int(r["port"]), "proto": r["proto"], "hits": int(r["hits"])} for r in rows]

    raise ValueError(f"unsupported top-by dimension: {by}")


def get_ip_detail(
    conn: sqlite3.Connection,
    raw_ip: str,
    now: Optional[int] = None,
    port_limit: int = 200,
    snort_limit: int = 50,
    lock: Optional[threading.RLock] = None,
) -> Optional[dict]:
    ip = normalize_ip(raw_ip)
    if not ip:
        raise ValueError("invalid IP address")
    ts_now = int(now if now is not None else time.time())
    cutoff_24h = ts_now - 86400
    cutoff_1h = ts_now - 3600
    p_lim = max(1, min(1000, int(port_limit)))
    s_lim = max(1, min(200, int(snort_limit)))

    with _with_lock(conn, lock):
        cache_row = conn.execute(
            "SELECT country, city, lat, lon, asn, org FROM ip_cache WHERE ip = ?",
            (ip,),
        ).fetchone()
        agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_hits,
                MIN(ts) AS first_seen,
                MAX(ts) AS last_seen,
                COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS hits_1h,
                COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS hits_24h
            FROM events
            WHERE src_ip = ?
            """,
            (cutoff_1h, cutoff_24h, ip),
        ).fetchone()
        total_hits = int(agg["total_hits"] or 0)
        if total_hits == 0 and cache_row is None:
            return None

        src_rows = conn.execute(
            "SELECT DISTINCT source FROM events WHERE src_ip = ? ORDER BY source ASC",
            (ip,),
        ).fetchall()
        lvl_rows = conn.execute(
            "SELECT DISTINCT level FROM events WHERE src_ip = ?",
            (ip,),
        ).fetchall()
        port_rows = conn.execute(
            "SELECT DISTINCT dst_port FROM events WHERE src_ip = ? AND dst_port IS NOT NULL ORDER BY dst_port ASC LIMIT ?",
            (ip, p_lim + 1),
        ).fetchall()
        snort_rows = conn.execute(
            """
            SELECT snort_sid, snort_msg, COUNT(*) AS cnt
            FROM events
            WHERE src_ip = ? AND kind = 'snort'
            GROUP BY snort_sid, snort_msg
            ORDER BY cnt DESC, COALESCE(CAST(snort_sid AS TEXT), '') ASC
            LIMIT ?
            """,
            (ip, s_lim + 1),
        ).fetchall()

    top_lvl = "LOW"
    for r in lvl_rows:
        top_lvl = max_level(top_lvl, str(r["level"]))

    ports_truncated = len(port_rows) > p_lim
    snort_truncated = len(snort_rows) > s_lim

    return {
        "ip": ip,
        "country": cache_row["country"] if cache_row else None,
        "city": cache_row["city"] if cache_row else None,
        "lat": cache_row["lat"] if cache_row else None,
        "lon": cache_row["lon"] if cache_row else None,
        "asn": cache_row["asn"] if cache_row else None,
        "org": cache_row["org"] if cache_row else None,
        "sources": [str(r["source"]) for r in src_rows],
        "level": top_lvl,
        "total_hits": total_hits,
        "hits_1h": int(agg["hits_1h"] or 0),
        "hits_24h": int(agg["hits_24h"] or 0),
        "first_seen": int(agg["first_seen"]) if agg["first_seen"] is not None else None,
        "last_seen": int(agg["last_seen"]) if agg["last_seen"] is not None else None,
        "ports": [int(r["dst_port"]) for r in port_rows[:p_lim]],
        "ports_truncated": ports_truncated,
        "snort_signatures": [
            {
                "sid": int(r["snort_sid"]) if r["snort_sid"] is not None else None,
                "msg": r["snort_msg"],
                "count": int(r["cnt"]),
            }
            for r in snort_rows[:s_lim]
        ],
        "snort_truncated": snort_truncated,
        "abuseipdb_url": f"https://www.abuseipdb.com/check/{ip}",
    }


def _candidate_in_net(raw_ip: str, net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.version == net.version and addr in net


def _ipv6_prefix_sql_ranges(net: ipaddress.IPv6Network) -> list[tuple[str, str]]:
    """Return index-scannable (lo, hi) string ranges matching canonical RFC 5952 IPv6 strings in a /48 network."""
    h0, h1, h2 = (format(int(g, 16), "x") for g in net.network_address.exploded.split(":")[:3])
    if h0 != "0" and h1 != "0" and h2 != "0":
        return [(f"{h0}:{h1}:{h2}:", f"{h0}:{h1}:{h2};")]
    if h0 != "0" and h1 != "0":
        return [(f"{h0}:{h1}:", f"{h0}:{h1};")]
    if h0 != "0":
        return [(f"{h0}:", f"{h0};")]
    return [("0:", "0;"), ("::", ":;")]


def get_masked_prefix_detail(
    conn: sqlite3.Connection,
    raw_ip_or_prefix: str,
    now: Optional[int] = None,
    port_limit: int = 200,
    snort_limit: int = 50,
    lock: Optional[threading.RLock] = None,
) -> Optional[dict]:
    """Aggregate all observed events and redacted GeoIP across a /24 (IPv4) or /48 (IPv6) prefix."""
    canonical_masked, net = parse_masked_prefix(raw_ip_or_prefix)
    ts_now = int(now if now is not None else time.time())
    cutoff_24h = ts_now - 86400
    cutoff_1h = ts_now - 3600
    p_lim = max(1, min(1000, int(port_limit)))
    s_lim = max(1, min(200, int(snort_limit)))

    with _with_lock(conn, lock):
        ev_candidates: list[str] = []
        if isinstance(net, ipaddress.IPv4Network):
            octets = str(net.network_address).split(".")
            lo = f"{octets[0]}.{octets[1]}.{octets[2]}."
            hi = f"{octets[0]}.{octets[1]}.{octets[2]}/"
            ev_candidates = [
                str(r[0])
                for r in conn.execute(
                    "SELECT DISTINCT src_ip FROM events WHERE src_ip >= ? AND src_ip < ?",
                    (lo, hi),
                ).fetchall()
            ]
        else:
            for lo, hi in _ipv6_prefix_sql_ranges(net):
                ev_candidates.extend(
                    str(r[0])
                    for r in conn.execute(
                        "SELECT DISTINCT src_ip FROM events WHERE src_ip >= ? AND src_ip < ?",
                        (lo, hi),
                    ).fetchall()
                )

        matched_ips = sorted({ip for ip in ev_candidates if _candidate_in_net(ip, net)})
        if not matched_ips:
            return None

        total_hits = 0
        hits_1h = 0
        hits_24h = 0
        first_seen: Optional[int] = None
        last_seen: Optional[int] = None
        sources: set[str] = set()
        top_lvl = "LOW"
        all_ports: set[int] = set()
        snort_counts: dict[tuple[Optional[int], Optional[str]], int] = {}
        country_counts: dict[str, int] = {}
        country_coords: dict[str, tuple[float, float]] = {}
        fallback_coords: Optional[tuple[float, float]] = None

        chunk_size = 500
        for idx in range(0, len(matched_ips), chunk_size):
            chunk = matched_ips[idx : idx + chunk_size]
            placeholders = ",".join("?" for _ in chunk)

            agg = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total_hits,
                    MIN(ts) AS first_seen,
                    MAX(ts) AS last_seen,
                    COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS hits_1h,
                    COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS hits_24h
                FROM events
                WHERE src_ip IN ({placeholders})
                """,
                [cutoff_1h, cutoff_24h, *chunk],
            ).fetchone()
            total_hits += int(agg["total_hits"] or 0)
            hits_1h += int(agg["hits_1h"] or 0)
            hits_24h += int(agg["hits_24h"] or 0)
            if agg["first_seen"] is not None:
                c_first = int(agg["first_seen"])
                first_seen = c_first if first_seen is None else min(first_seen, c_first)
            if agg["last_seen"] is not None:
                c_last = int(agg["last_seen"])
                last_seen = c_last if last_seen is None else max(last_seen, c_last)

            for r in conn.execute(
                f"SELECT DISTINCT source FROM events WHERE src_ip IN ({placeholders})",
                chunk,
            ).fetchall():
                sources.add(str(r["source"]))

            for r in conn.execute(
                f"SELECT DISTINCT level FROM events WHERE src_ip IN ({placeholders})",
                chunk,
            ).fetchall():
                top_lvl = max_level(top_lvl, str(r["level"]))

            for r in conn.execute(
                f"SELECT DISTINCT dst_port FROM events WHERE src_ip IN ({placeholders}) AND dst_port IS NOT NULL",
                chunk,
            ).fetchall():
                all_ports.add(int(r["dst_port"]))

            for r in conn.execute(
                f"""
                SELECT snort_sid, snort_msg, COUNT(*) AS cnt
                FROM events
                WHERE src_ip IN ({placeholders}) AND kind = 'snort'
                GROUP BY snort_sid, snort_msg
                """,
                chunk,
            ).fetchall():
                key = (int(r["snort_sid"]) if r["snort_sid"] is not None else None, r["snort_msg"])
                snort_counts[key] = snort_counts.get(key, 0) + int(r["cnt"])

            for r in conn.execute(
                f"SELECT country, lat, lon FROM ip_cache WHERE ip IN ({placeholders}) ORDER BY ip ASC",
                chunk,
            ).fetchall():
                c_name = str(r["country"]) if r["country"] else None
                if c_name:
                    country_counts[c_name] = country_counts.get(c_name, 0) + 1
                if r["lat"] is not None and r["lon"] is not None:
                    clat = coarse_coord(r["lat"])
                    clon = coarse_coord(r["lon"])
                    if clat is not None and clon is not None:
                        coords = (clat, clon)
                        if fallback_coords is None:
                            fallback_coords = coords
                        if c_name and c_name not in country_coords:
                            country_coords[c_name] = coords

    if total_hits == 0:
        return None

    sorted_ports = sorted(all_ports)
    ports_truncated = len(sorted_ports) > p_lim

    sorted_snort = sorted(
        snort_counts.items(),
        key=lambda item: (-item[1], str(item[0][0]) if item[0][0] is not None else "", item[0][1] or ""),
    )
    snort_truncated = len(sorted_snort) > s_lim

    best_country: Optional[str] = None
    if country_counts:
        best_country = min(country_counts.items(), key=lambda item: (-item[1], item[0]))[0]

    chosen_coords = (country_coords.get(best_country) if best_country else None) or fallback_coords
    rep_lat = chosen_coords[0] if chosen_coords else None
    rep_lon = chosen_coords[1] if chosen_coords else None

    return {
        "ip": canonical_masked,
        "country": best_country,
        "city": None,
        "lat": rep_lat,
        "lon": rep_lon,
        "asn": None,
        "org": None,
        "sources": sorted(sources),
        "level": top_lvl,
        "total_hits": total_hits,
        "hits_1h": hits_1h,
        "hits_24h": hits_24h,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "ports": sorted_ports[:p_lim],
        "ports_truncated": ports_truncated,
        "snort_signatures": [
            {
                "sid": sid,
                "msg": msg,
                "count": cnt,
            }
            for (sid, msg), cnt in sorted_snort[:s_lim]
        ],
        "snort_truncated": snort_truncated,
        "abuseipdb_url": None,
        "privacy": True,
    }
