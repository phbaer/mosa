"""FIRST EPSS scores, fetched and cached by mosa for ranking.

The bulk feed is published once a day. A refresh replaces the whole table in
one transaction, so a reader sees either the previous or the new feed, never a
mix. A failed or invalid download keeps the last good table and records the
error. Scores are context for ordering only; they are not exploitation
evidence and never write assessments.
"""

import asyncio
import csv
import hashlib
import io
import logging
import os
import re
import sqlite3
import threading
import time
import zlib
from collections.abc import Iterable
from contextlib import closing
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import system_timers
from .outbound_tls import ssl_context

logger = logging.getLogger(__name__)

# The current-day alias answers with one redirect to that day's dated file.
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
FEED_HOST = urlsplit(EPSS_URL).hostname
CVE = re.compile(r"CVE-\d{4}-\d{4,19}\Z")
TTL_SECONDS = 24 * 60 * 60
RETRY_SECONDS = 60 * 60
MAX_DOWNLOAD_BYTES = 16 * 1024 * 1024
MAX_TEXT_BYTES = 48 * 1024 * 1024
MAX_ROWS = 1_000_000
MIN_ROWS = 100_000  # Guards against a truncated or placeholder feed.
HEADER = ["cve", "epss", "percentile"]
MODEL_LINE = re.compile(r"#model_version:(?P<model>[^,]+),score_date:(?P<date>\S+)")
SCHEMA = (
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS scores (cve TEXT PRIMARY KEY, epss REAL NOT NULL, percentile REAL NOT NULL)",
)


def group_epss(identifiers: Iterable[str], scores: dict[str, float]) -> float | None:
    """The highest EPSS of the CVE identifiers among these, or None when none has a score."""
    rank = group_epss_rank(identifiers, scores, {})
    return rank[0] if rank else None


def group_epss_rank(
    identifiers: Iterable[str], scores: dict[str, float], percentiles: dict[str, float]
) -> tuple[float, float | None] | None:
    """The highest EPSS among these CVEs and that CVE's percentile, or None when none has a score.

    The percentile belongs to the same CVE as the probability, so the two never mix
    values from different identifiers of one group.
    """
    known = [
        (scores[cve], percentiles.get(cve))
        for cve in (str(value).strip().upper() for value in identifiers)
        if CVE.fullmatch(cve) and cve in scores
    ]
    return max(known, key=lambda item: item[0]) if known else None


def get_epss_cache_path() -> str:
    return os.getenv("MOSA_EPSS_CACHE_PATH") or str(
        Path(os.getenv("MOSA_DT_CACHE_PATH", "data/dt_cache")) / "epss.sqlite3"
    )


def enabled() -> bool:
    return os.getenv("MOSA_EPSS_ENABLED", "true").lower() in {"true", "1", "yes"}


def parse_feed(text: str) -> tuple[dict, dict[str, tuple[float, float]]]:
    """Return the feed metadata and CVE -> (epss, percentile). Raises ValueError."""
    lines = text.splitlines()
    if not lines or not lines[0].startswith("#"):
        raise ValueError("EPSS feed has no metadata line")
    match = MODEL_LINE.match(lines[0])
    if not match:
        raise ValueError("EPSS feed metadata is not recognised")
    meta = {"model_version": match["model"], "score_date": match["date"]}
    try:
        datetime.fromisoformat(meta["score_date"])
    except ValueError as exc:
        raise ValueError("EPSS score date is invalid") from exc
    reader = csv.reader(io.StringIO("\n".join(lines[1:])))
    header = next(reader, None)
    if header != HEADER:
        raise ValueError("EPSS feed header is not recognised")
    scores: dict[str, tuple[float, float]] = {}
    for row in reader:
        if len(scores) >= MAX_ROWS:
            raise ValueError("EPSS feed has too many rows")
        if len(row) != 3:
            raise ValueError("EPSS row has the wrong number of columns")
        cve, epss_text, percentile_text = row
        if not CVE.fullmatch(cve) or cve in scores:
            raise ValueError("EPSS feed has an invalid or duplicate identifier")
        epss, percentile = float(epss_text), float(percentile_text)
        if not (0.0 <= epss <= 1.0 and 0.0 <= percentile <= 1.0):
            raise ValueError("EPSS value out of range")
        scores[cve] = (epss, percentile)
    if len(scores) < MIN_ROWS:
        raise ValueError("EPSS feed is too small to be complete")
    return meta, scores


def decompress_bounded(content: bytes) -> str:
    """Gunzip with an output cap, so a hostile archive cannot exhaust memory."""
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    data = inflater.decompress(content, MAX_TEXT_BYTES)
    if inflater.unconsumed_tail or not inflater.eof:
        raise ValueError("EPSS download is too large or truncated")
    return data.decode("utf-8")


class EpssService:
    def __init__(self, path: str, *, transport=None, clock=time.time):
        self.path = path
        self.transport = transport
        self.clock = clock
        self.lock = asyncio.Lock()
        self.snapshot_lock = threading.RLock()
        self.snapshot_cache = None
        # Counts this process's writes, so a snapshot sees its own write even
        # when the file's mtime and size do not change within one clock tick.
        self.write_count = 0

    def snapshot(self) -> dict:
        """Read-only table for ranking. Never fetches; keyed by a revision."""
        with self.snapshot_lock:
            try:
                stat = Path(self.path).stat()
                stamp = (stat.st_mtime_ns, stat.st_size, self.write_count)
            except FileNotFoundError:
                stamp = None
            cached = self.snapshot_cache
            if cached and cached["stamp"] == stamp:
                return cached
            scores: dict[str, float] = {}
            percentiles: dict[str, float] = {}
            meta: dict[str, str] = {}
            if stamp is not None:
                try:
                    uri = Path(self.path).absolute().as_uri() + "?mode=ro"
                    with closing(
                        sqlite3.connect(uri, uri=True, timeout=5)
                    ) as connection:
                        meta = dict(connection.execute("SELECT key, value FROM meta"))
                        for cve, epss, percentile in connection.execute(
                            "SELECT cve, epss, percentile FROM scores"
                        ):
                            scores[cve] = epss
                            percentiles[cve] = percentile
                except sqlite3.Error:
                    logger.warning("EPSS cache unavailable for ranking")
                    scores, percentiles, meta = {}, {}, {}
            self.snapshot_cache = {
                "stamp": stamp,
                "scores": scores,
                "percentiles": percentiles,
                "revision": ("epss", stamp),
                "model_version": meta.get("model_version", ""),
                "score_date": meta.get("score_date", ""),
                "checked": float(meta["checked"]) if meta.get("checked") else None,
                "error": meta.get("error") or None,
            }
            return self.snapshot_cache

    def _write(self, scores: dict | None, meta: dict) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=10)) as connection:
            for statement in SCHEMA:
                connection.execute(statement)
            with connection:  # One transaction: readers never see a partial table.
                if scores is not None:
                    connection.execute("DELETE FROM scores")
                    connection.executemany(
                        "INSERT INTO scores VALUES (?, ?, ?)",
                        (
                            (cve, epss, percentile)
                            for cve, (epss, percentile) in scores.items()
                        ),
                    )
                connection.executemany(
                    "INSERT OR REPLACE INTO meta VALUES (?, ?)",
                    [
                        (key, str(value))
                        for key, value in meta.items()
                        if value is not None
                    ],
                )
        with self.snapshot_lock:
            self.write_count += 1

    def _meta(self) -> dict:
        if not Path(self.path).exists():
            return {}
        with closing(sqlite3.connect(self.path, timeout=10)) as connection:
            try:
                return dict(connection.execute("SELECT key, value FROM meta"))
            except sqlite3.OperationalError:
                return {}

    async def refresh(self, force: bool = False) -> dict:
        async with self.lock:
            meta = await asyncio.to_thread(self._meta)
            now = self.clock()
            if (
                not force
                and meta.get("checked")
                and not meta.get("error")
                and now - float(meta["checked"]) < system_timers.seconds("epss_refresh")
            ):
                return meta
            if (
                meta.get("attempted")
                and now - float(meta["attempted"]) < RETRY_SECONDS
                and not force
            ):
                return meta
            meta = {**meta, "attempted": str(now)}
            headers = {"Accept": "text/csv", "User-Agent": "mosa-EPSS/1.0"}
            if meta.get("etag"):
                headers["If-None-Match"] = meta["etag"]
            try:
                async with (
                    httpx.AsyncClient(
                        verify=ssl_context(),
                        transport=self.transport,
                        timeout=30,
                        follow_redirects=True,
                        max_redirects=1,
                        event_hooks={"request": [_stay_on_feed_host]},
                    ) as client,
                    client.stream("GET", EPSS_URL, headers=headers) as response,
                ):
                    if response.status_code == 304 and meta.get("checked"):
                        meta.update(checked=str(now), error="")
                    else:
                        response.raise_for_status()
                        content = bytearray()
                        async for chunk in response.aiter_bytes():
                            content.extend(chunk)
                            if len(content) > MAX_DOWNLOAD_BYTES:
                                raise ValueError("EPSS download too large")
                        feed_meta, scores = parse_feed(
                            decompress_bounded(bytes(content))
                        )
                        etag = (
                            response.headers.get("etag")
                            or hashlib.sha256(bytes(content)).hexdigest()
                        )
                        await asyncio.to_thread(
                            self._write,
                            scores,
                            {
                                **feed_meta,
                                "checked": now,
                                "attempted": now,
                                "etag": etag,
                                "error": "",
                                "count": len(scores),
                            },
                        )
                        return await asyncio.to_thread(self._meta)
            except (httpx.HTTPError, ValueError, zlib.error, UnicodeDecodeError) as exc:
                # Keep the last good table and its check time; record the failure.
                meta["error"] = (
                    "EPSS source unavailable or invalid; cached scores may be stale."
                )
                logger.warning("EPSS refresh failed: %s", type(exc).__name__)
            await asyncio.to_thread(self._write, None, meta)
            return meta


_service_lock = threading.Lock()


@lru_cache(maxsize=1)
def _service(path: str) -> EpssService:
    return EpssService(path)


def get_service() -> EpssService:
    path = get_epss_cache_path()
    with _service_lock:
        return _service(path)


async def _stay_on_feed_host(request: httpx.Request) -> None:
    """Every request, including a followed redirect, must go to the feed host over HTTPS."""
    if request.url.host != FEED_HOST or request.url.scheme != "https":
        raise ValueError("EPSS redirect leaves the feed host")


async def run_epss_refresh_loop() -> None:
    while enabled():
        try:
            await get_service().refresh()
        except Exception:
            logger.exception("EPSS refresh failed")
        await asyncio.sleep(
            3600
        )  # The daily TTL and retry cooldown decide when to download.
