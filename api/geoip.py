"""Local MaxMind GeoLite2 lookup backed by SQLite 30-day ip_cache."""
from __future__ import annotations

import logging
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)
DEFAULT_CACHE_TTL_SECONDS = 30 * 24 * 3600


@dataclass(frozen=True)
class GeoInfo:
    ip: str
    country: Optional[str] = None
    city: Optional[str] = None
    lat: Optional[float] = None
    lon: Optional[float] = None
    asn: Optional[int] = None
    org: Optional[str] = None


class GeoLookup:
    """Queries local GeoLite2 City + ASN .mmdb databases and caches results for 30 days."""

    def __init__(
        self,
        city_db_path: str | Path | None = None,
        asn_db_path: str | Path | None = None,
        cache_ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
    ) -> None:
        self.city_db_path = Path(city_db_path) if city_db_path else None
        self.asn_db_path = Path(asn_db_path) if asn_db_path else None
        self.cache_ttl_seconds = cache_ttl_seconds
        self._city_reader = None
        self._asn_reader = None
        self._city_mtime: Optional[int] = None
        self._asn_mtime: Optional[int] = None

    @staticmethod
    def _file_mtime(path: Optional[Path]) -> Optional[int]:
        if not path:
            return None
        try:
            st = path.stat()
        except OSError:
            return None
        return st.st_mtime_ns if st else None

    def _ensure_readers(self) -> None:
        try:
            import geoip2.database  # type: ignore
        except ImportError:
            return

        city_mtime = self._file_mtime(self.city_db_path)
        if city_mtime is not None and city_mtime != self._city_mtime:
            if self._city_reader is not None:
                try:
                    self._city_reader.close()
                except Exception:
                    pass
                self._city_reader = None
            try:
                self._city_reader = geoip2.database.Reader(str(self.city_db_path))
                self._city_mtime = city_mtime
            except Exception as exc:
                logger.warning("Failed to open GeoLite2 City DB %s: %s", self.city_db_path, exc)
                self._city_reader = None
                self._city_mtime = city_mtime

        asn_mtime = self._file_mtime(self.asn_db_path)
        if asn_mtime is not None and asn_mtime != self._asn_mtime:
            if self._asn_reader is not None:
                try:
                    self._asn_reader.close()
                except Exception:
                    pass
                self._asn_reader = None
            try:
                self._asn_reader = geoip2.database.Reader(str(self.asn_db_path))
                self._asn_mtime = asn_mtime
            except Exception as exc:
                logger.warning("Failed to open GeoLite2 ASN DB %s: %s", self.asn_db_path, exc)
                self._asn_reader = None
                self._asn_mtime = asn_mtime

    def lookup_mmdb(self, ip: str) -> GeoInfo:
        """Query local .mmdb readers; returns empty GeoInfo if DBs or geoip2 are unavailable."""
        self._ensure_readers()
        country = city = org = None
        lat = lon = None
        asn = None
        if self._city_reader is not None:
            try:
                rec = self._city_reader.city(ip)
                country = rec.country.iso_code or rec.country.name
                city = rec.city.name
                lat = rec.location.latitude
                lon = rec.location.longitude
            except Exception:
                pass
        if self._asn_reader is not None:
            try:
                rec = self._asn_reader.asn(ip)
                asn = rec.autonomous_system_number
                org = rec.autonomous_system_organization
            except Exception:
                pass
        return GeoInfo(ip=ip, country=country, city=city, lat=lat, lon=lon, asn=asn, org=org)

    def get_or_update(self, conn: sqlite3.Connection, ip: str, now: Optional[int] = None) -> GeoInfo:
        ts_now = int(now if now is not None else time.time())
        row = conn.execute(
            "SELECT country, city, lat, lon, asn, org, cached_at FROM ip_cache WHERE ip = ?",
            (ip,),
        ).fetchone()
        if row is not None and (ts_now - int(row[6])) < self.cache_ttl_seconds:
            return GeoInfo(ip=ip, country=row[0], city=row[1], lat=row[2], lon=row[3], asn=row[4], org=row[5])

        fresh = self.lookup_mmdb(ip)
        if (
            fresh.country is None
            and fresh.city is None
            and fresh.lat is None
            and fresh.lon is None
            and fresh.asn is None
            and fresh.org is None
        ):
            # Never cache empty lookups for 30 days (e.g. before geoipupdate finishes initial download).
            return fresh
        conn.execute(
            """
            INSERT INTO ip_cache(ip, country, city, lat, lon, asn, org, cached_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                country=excluded.country,
                city=excluded.city,
                lat=excluded.lat,
                lon=excluded.lon,
                asn=excluded.asn,
                org=excluded.org,
                cached_at=excluded.cached_at
            """,
            (fresh.ip, fresh.country, fresh.city, fresh.lat, fresh.lon, fresh.asn, fresh.org, ts_now),
        )
        return fresh

    def close(self) -> None:
        for r in (self._city_reader, self._asn_reader):
            if r is not None:
                try:
                    r.close()
                except Exception:
                    pass
        self._city_reader = None
        self._asn_reader = None
