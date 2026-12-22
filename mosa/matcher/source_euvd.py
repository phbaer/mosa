"""The EU Vulnerability Database (EUVD, ENISA): a European advisory feed (ADR 0009).

EUVD publishes a JSON search API with a date filter on ``dateUpdated``, so the
adapter reads the records changed since its cursor (delta). It has no bulk
dump: the first sync reads the last ``BULK_DAYS`` days (about 2,000 records a
day in December 2026), and a sync whose window holds more than ``MAX_RECORDS``
records fails instead of storing a partial feed. Records carry the aliases
that link to CVE and GHSA ids. Each product keeps its vendor, its name and its
``product_version`` as a product specification (ADR 0029); the flattened names
stay for display. EUVD names no package ecosystem, so these are not matched to
packages yet.

Cursor: the day (``yyyy-mm-dd``) of the newest ``dateUpdated`` read. The next
sync starts on that day again, so a record on the boundary is read twice; the
store upserts by id, so the repeat is harmless.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from urllib.parse import urlencode

from .advisory import (
    Advisory,
    ProductSpec,
    Rejection,
    Severity,
    SourceDescription,
    safe_url,
)
from .feeds import FeedSource

EUVD_HOST = "euvdservices.enisa.europa.eu"
SEARCH_URL = f"https://{EUVD_HOST}/api/search"
PAGE_SIZE = 100
BULK_DAYS = 14
MAX_RECORDS = 50_000
_DATE_FORMAT = "%b %d, %Y, %I:%M:%S %p"


def parse_when(text: str) -> str | None:
    """EUVD's ``Dec 12, 2026, 4:16:07 PM`` as an ISO-8601 UTC timestamp."""
    try:
        return datetime.strptime(text, _DATE_FORMAT).replace(tzinfo=UTC).isoformat()
    except (TypeError, ValueError):
        return None


def _euvd_severities(item: dict) -> tuple[Severity, ...]:
    """EUVD's base score and its vector: the one rating EUVD states, so it is the designated one."""
    vector = item.get("baseScoreVector")
    score = item.get("baseScore")
    if not isinstance(vector, str) or not vector.strip():
        vector = None
    if not isinstance(score, (int, float)):
        score = None
    if vector is None and score is None:
        return ()
    return (Severity(vector=vector.strip() if vector else None, score=float(score) if score is not None else None,
                     designated=True),)


def _text_or_none(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _euvd_products(item: dict) -> tuple[str, ...]:
    """Vendor and product names EUVD gives as free text; EUVD has no CPE for them."""
    names: list[str] = []
    for vendor in item.get("enisaIdVendor") or []:
        name = ((vendor.get("vendor") or {}).get("name") if isinstance(vendor, dict) else None)
        if isinstance(name, str) and name.strip() and name.strip().lower() != "n/a":
            names.append(name.strip())
    for entry in item.get("enisaIdProduct") or []:
        product = (entry.get("product") or {}) if isinstance(entry, dict) else {}
        name = product.get("name") if isinstance(product, dict) else None
        vendor = (product.get("vendor") or {}).get("name") if isinstance(product, dict) and isinstance(product.get("vendor"), dict) else None
        if isinstance(name, str) and name.strip():
            label = name.strip()
            if isinstance(vendor, str) and vendor.strip() and vendor.strip().lower() != "n/a":
                label = f"{vendor.strip()} {label}"
            names.append(label)
    return tuple(dict.fromkeys(names))


def _named(value: object) -> str | None:
    """A vendor or product name as EUVD states it; ``n/a`` and blanks are no name."""
    text = _text_or_none(value)
    return None if text is None or text.lower() == "n/a" else text


def _euvd_product_specs(item: dict) -> tuple[ProductSpec, ...]:
    """Each product entry as a specification: its vendor, its name and its ``product_version``, as written."""
    specs: list[ProductSpec] = []
    for entry in item.get("enisaIdProduct") or []:
        if not isinstance(entry, dict):
            continue
        product = entry.get("product") if isinstance(entry.get("product"), dict) else {}
        vendor = product.get("vendor") if isinstance(product.get("vendor"), dict) else {}
        name = _named(product.get("name"))
        version = _text_or_none(entry.get("product_version"))
        if name is None and version is None:
            continue
        specs.append(ProductSpec(vendor=_named(vendor.get("name")), name=name, cpe=None,
                                 version=version, status="affected"))
    return tuple(dict.fromkeys(specs))


def _euvd_references(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        value = value.splitlines()
    if not isinstance(value, list):
        return ()
    return tuple(dict.fromkeys(url for url in (safe_url(item) for item in value) if url))


def _aliases(text: object) -> tuple[str, ...]:
    if not isinstance(text, str):
        return ()
    return tuple(dict.fromkeys(line.strip() for line in text.splitlines() if line.strip()))


class EuvdSource(FeedSource):
    hosts = frozenset({EUVD_HOST})

    def __init__(self, fetch=None, *, today: date | None = None) -> None:
        super().__init__(fetch)
        self._today = today
        self.description = SourceDescription(
            name="euvd",
            licence="ENISA EUVD terms of use; check them before export",
            attribution="EU Vulnerability Database (EUVD), ENISA, https://euvd.enisa.europa.eu",
            role="enrichment",
        )

    def _current_day(self) -> date:
        return self._today or datetime.now(UTC).date()

    def sync(self, cursor: str | None) -> tuple[str | None, Iterator[Advisory | Rejection]]:
        """Read the records changed since ``cursor`` (or the bulk window when it is None)."""
        today = self._current_day()
        start = date.fromisoformat(cursor) if cursor else today - timedelta(days=BULK_DAYS)
        items = self._all_items(start, today)
        newest = cursor
        advisories: list[Advisory | Rejection] = []
        for item in items:
            identifier = item.get("id") if isinstance(item, dict) else None
            if not isinstance(identifier, str) or not identifier.strip():
                advisories.append(Rejection("items[]", "entry without an EUVD id"))
                continue
            modified = parse_when(item.get("dateUpdated"))
            if modified is not None and (newest is None or modified[:10] > newest):
                newest = modified[:10]
            advisories.append(Advisory(
                source=self.description.stored_as,
                advisory_id=identifier.strip(),
                aliases=_aliases(item.get("aliases")),
                published=parse_when(item.get("datePublished")),
                modified=modified,
                severities=_euvd_severities(item),
                description=_text_or_none(item.get("description")),
                products=_euvd_products(item),
                references=_euvd_references(item.get("references")),
                product_specs=_euvd_product_specs(item),
            ))
        return newest, iter(advisories)

    def _all_items(self, start: date, end: date) -> list[dict]:
        items: list[dict] = []
        page = 0
        while True:
            query = urlencode({
                "fromUpdatedDate": start.isoformat(),
                "toUpdatedDate": end.isoformat(),
                "size": PAGE_SIZE,
                "page": page,
            })
            body, _ = self._get(f"{SEARCH_URL}?{query}")
            document = json.loads(body)
            if not isinstance(document, dict) or not isinstance(document.get("items"), list):
                raise ValueError("EUVD answered without an items list")
            total = int(document.get("total") or 0)
            if total > MAX_RECORDS:
                raise ValueError(f"EUVD window holds {total} records, above the {MAX_RECORDS} limit")
            batch = document["items"]
            items.extend(batch)
            page += 1
            if not batch or page * PAGE_SIZE >= total:
                return items
