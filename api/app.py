"""FastAPI application for HTX Live Threat Map (LAN/Tailscale read-only API + internal Loki batch ingest)."""
from __future__ import annotations

import asyncio
import logging
import os
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel, Field, ValidationError

from .exclusions import ExclusionFilter
from .geoip import GeoLookup
from .parsers import DEFAULT_WAN_INTERFACES, ParsedEvent, parse_log_entry, parse_loki_timestamp
from .privacy import effective_privacy, is_privacy_enforced, redact_config, redact_live_event
from .rules import ThreatRules
from .storage import (
    close_db,
    get_ip_detail,
    get_live_page,
    get_masked_prefix_detail,
    get_top,
    ingest_events,
    open_db,
)

MAX_STREAMS_PER_INGEST = 500
MAX_VALUES_PER_STREAM = 5000
MAX_TOTAL_VALUES_PER_INGEST = 10_000
MAX_INGEST_BODY_BYTES = 8 * 1024 * 1024
MAX_LOG_LINE_BYTES = 16_384
_TRUTHY = frozenset({"1", "true", "yes", "on"})
logger = logging.getLogger(__name__)


def is_read_only() -> bool:
    """Return True when THREAT_MAP_READ_ONLY disables /internal/ingest on public fronts."""
    return str(os.environ.get("THREAT_MAP_READ_ONLY", "")).strip().lower() in _TRUTHY


async def _read_bounded_body(request: Request, max_bytes: int = MAX_INGEST_BODY_BYTES) -> bytes:
    """Read request stream incrementally and abort immediately with HTTP 413 if chunks exceed max_bytes."""
    cl_raw = request.headers.get("content-length")
    if cl_raw is not None:
        try:
            if int(cl_raw) > max_bytes:
                raise HTTPException(status_code=413, detail="ingest payload too large")
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail="ingest payload too large")
        chunks.append(chunk)
    return b"".join(chunks)


class LokiStream(BaseModel):
    stream: dict[str, Any] = Field(default_factory=dict)
    values: list[Any] = Field(default_factory=list)


class LokiIngestRequest(BaseModel):
    streams: list[LokiStream] = Field(default_factory=list, max_length=MAX_STREAMS_PER_INGEST)


def _float_env(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, str(default)))
    except ValueError:
        return default


def create_app(
    *,
    db_path: str | Path | None = None,
    rules_path: str | Path | None = None,
    exclusions_path: str | Path | None = None,
) -> FastAPI:
    resolved_db = str(db_path or os.environ.get("THREAT_MAP_DB", "/data/threat_map.db"))
    resolved_rules = rules_path or os.environ.get("RULES_PATH", "/config/rules.yaml")
    resolved_excl = exclusions_path or os.environ.get("EXCLUSIONS_PATH", "/config/exclusions.yaml")
    wan_ifaces = [
        i.strip() for i in os.environ.get("WAN_INTERFACES", ",".join(DEFAULT_WAN_INTERFACES)).split(",") if i.strip()
    ]

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        conn = open_db(resolved_db)
        rules = ThreatRules.from_yaml(resolved_rules if Path(resolved_rules).exists() else None)
        exclusions = ExclusionFilter.from_config(resolved_excl if Path(resolved_excl).exists() else None)
        if not os.environ.get("OWN_PUBLIC_IPS", "").strip():
            logger.warning("OWN_PUBLIC_IPS is empty; configure your public WAN/VPS IPs to ensure self-traffic is excluded")
        logger.info("Threat Map API starting (privacy_enforced=%s)", is_privacy_enforced())
        geo = GeoLookup(
            city_db_path=os.environ.get("GEOIP_CITY_DB", "/geoip/GeoLite2-City.mmdb"),
            asn_db_path=os.environ.get("GEOIP_ASN_DB", "/geoip/GeoLite2-ASN.mmdb"),
            cache_ttl_seconds=int(os.environ.get("GEOIP_CACHE_TTL_SECONDS", str(30 * 86400))),
        )
        application.state.conn = conn
        application.state.db_lock = threading.RLock()
        application.state.rules = rules
        application.state.exclusions = exclusions
        application.state.geo = geo
        try:
            yield
        finally:
            geo.close()
            close_db(conn)

    app = FastAPI(title="HTX Live Threat Map API", version="1.0.0", lifespan=lifespan)

    @app.get("/health")
    def health(request: Request) -> dict[str, Any]:
        with request.app.state.db_lock:
            request.app.state.conn.execute("SELECT 1").fetchone()
        return {"status": "ok", "privacy_enforced": is_privacy_enforced()}

    @app.get("/api/config")
    def api_config(
        privacy: bool = Query(default=False),
    ) -> dict[str, Any]:
        enforced = is_privacy_enforced()
        priv = effective_privacy(privacy)
        raw_cfg = {
            "banner": "Blocked edge traffic, Snort alerts, fail2ban bans, and rejected SSH attempts (visibility only — no intrusions shown).",
            "targets": {
                "house": {
                    "label": os.environ.get("HOUSE_LABEL", "House"),
                    "lat": _float_env("HOUSE_LAT", 39.8283),
                    "lon": _float_env("HOUSE_LON", -98.5795),
                },
                "vps": {
                    "label": os.environ.get("VPS_LABEL", "VPS"),
                    "lat": _float_env("VPS_LAT", 50.1109),
                    "lon": _float_env("VPS_LON", 8.6821),
                },
            },
        }
        return redact_config(raw_cfg, privacy=priv, enforced=enforced)

    @app.get("/api/live")
    def api_live(
        request: Request,
        minutes: int = Query(default=15, ge=1, le=1440),
        source: str = Query(default="all", pattern="^(all|house|vps)$"),
        limit: int = Query(default=500, ge=1, le=2000),
        privacy: bool = Query(default=False),
    ) -> dict[str, Any]:
        enforced = is_privacy_enforced()
        priv = effective_privacy(privacy)
        effective_limit = min(limit, 500) if enforced else limit
        events, truncated, total = get_live_page(
            request.app.state.conn,
            minutes=minutes,
            source=source,
            limit=effective_limit,
            lock=request.app.state.db_lock,
        )
        if priv:
            events = [redact_live_event(e) for e in events]
        return {
            "minutes": minutes,
            "source": source,
            "limit": effective_limit,
            "total": total,
            "truncated": truncated,
            "privacy": priv,
            "privacy_enforced": enforced,
            "events": events,
        }

    @app.get("/api/top")
    def api_top(
        request: Request,
        window: str = Query(default="1h", pattern="^(1h|24h)$"),
        by: str = Query(default="ip", pattern="^(ip|country|port)$"),
        source: str = Query(default="all", pattern="^(all|house|vps)$"),
        limit: int = Query(default=10, ge=1, le=100),
        privacy: bool = Query(default=False),
    ) -> dict[str, Any]:
        enforced = is_privacy_enforced()
        priv = effective_privacy(privacy)
        return {
            "window": window,
            "by": by,
            "source": source,
            "privacy": priv,
            "privacy_enforced": enforced,
            "items": get_top(
                request.app.state.conn,
                window=window,
                by=by,
                source=source,
                limit=limit,
                privacy=priv,
                lock=request.app.state.db_lock,
            ),
        }

    @app.get("/api/ip/{raw_ip}")
    def api_ip(
        request: Request,
        raw_ip: str,
        privacy: bool = Query(default=False),
    ) -> dict[str, Any]:
        enforced = is_privacy_enforced()
        priv = effective_privacy(privacy)
        try:
            if priv:
                detail = get_masked_prefix_detail(
                    request.app.state.conn,
                    raw_ip,
                    lock=request.app.state.db_lock,
                )
            else:
                detail = get_ip_detail(request.app.state.conn, raw_ip, lock=request.app.state.db_lock)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if detail is None:
            raise HTTPException(status_code=404, detail="IP not observed")
        return {**detail, "privacy": priv, "privacy_enforced": enforced}

    @app.post("/internal/ingest")
    async def internal_ingest(request: Request) -> dict[str, int]:
        if is_read_only():
            raise HTTPException(status_code=403, detail="read-only public API instance")
        raw_body = await _read_bounded_body(request, MAX_INGEST_BODY_BYTES)
        try:
            payload = LokiIngestRequest.model_validate_json(raw_body)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors()) from exc

        parsed: list[ParsedEvent] = []
        unparsed = 0
        oversized = 0
        skipped_capped = 0
        seen_entries = 0
        for st in payload.streams:
            labels = st.stream
            source = str(labels.get("source", "")).strip()
            stream_name = str(labels.get("stream", "")).strip()
            if source not in ("house", "vps"):
                continue
            values = st.values
            if len(values) > MAX_VALUES_PER_STREAM:
                skipped_capped += len(values) - MAX_VALUES_PER_STREAM
            for entry in values[:MAX_VALUES_PER_STREAM]:
                if seen_entries >= MAX_TOTAL_VALUES_PER_INGEST:
                    skipped_capped += 1
                    continue
                seen_entries += 1
                if not isinstance(entry, (list, tuple)) or len(entry) < 2:
                    unparsed += 1
                    continue
                line = str(entry[1])
                if len(line.encode("utf-8", errors="replace")) > MAX_LOG_LINE_BYTES:
                    oversized += 1
                    continue
                ts_parsed = parse_loki_timestamp(entry[0])
                if ts_parsed is None:
                    unparsed += 1
                    continue
                ts_sec, ts_ns = ts_parsed
                ev = parse_log_entry(
                    line,
                    ts=ts_sec,
                    source=source,
                    stream=stream_name,
                    wan_interfaces=wan_ifaces,
                    ts_ns=ts_ns,
                )
                if ev is None:
                    unparsed += 1
                else:
                    parsed.append(ev)
        result = await asyncio.to_thread(
            ingest_events,
            request.app.state.conn,
            parsed,
            exclusions=request.app.state.exclusions,
            rules=request.app.state.rules,
            geo=request.app.state.geo,
            lock=request.app.state.db_lock,
        )
        result["unparsed"] = unparsed
        result["oversized"] = oversized
        result["skipped_capped"] = skipped_capped
        return result

    return app


app = create_app()
