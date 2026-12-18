"""A CSAF 2.0 provider: the BSI CERT-Bund WID WHITE feed (ADR 0009, phase 2a and 5a).

The provider publishes a ROLIE feed. Each entry links one CSAF document, its
SHA-512 and its OpenPGP signature. This adapter:

- reads the feed and takes the entries newer than the cursor, oldest first, in
  batches of at most ``max_documents``;
- downloads each document and refuses it unless its SHA-512 matches and its
  detached OpenPGP signature verifies against the pinned WID keys;
- yields one advisory per CVE the document covers, each with a typed link to
  the document (ADR 0009, decision 8). A document never merges CVE groups;
- reports a document it refuses, or that the provider answers with a client
  error, as a rejection and goes on. A network or server error fails the
  pass instead, which keeps the cursor, so the document is tried again.

The source is enabled: the product owner confirmed the pinned keys on
2026-12-15. Each vulnerability's ``known_affected`` and ``last_affected``
products are resolved through the document's product tree into product
specifications (ADR 0029). CPE 2.2 URIs become CPE 2.3 names. Documents read
before this was kept carry no product specifications until they are read again.

Cursor: the timestamp and id of the last entry processed. Older timestamp-only
cursors remain readable.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime

import httpx

from .advisory import (
    Advisory,
    HostNotAllowed,
    Link,
    Mitigation,
    ProductSpec,
    Rejection,
    Severity,
    SourceDescription,
    safe_url,
)
from .cpe_names import as_cpe_23
from .feeds import FeedSource, FeedTooLarge
from .signatures import SignatureError, verify_detached

WID_HOST = "wid.cert-bund.de"
WID_WHITE_FEED = "https://wid.cert-bund.de/.well-known/csaf/white/bsi-wid-white.json"
MAX_DOCUMENTS_PER_SYNC = 200


MAX_REASON_LENGTH = 300


def _when(text: str) -> datetime:
    return datetime.fromisoformat(text)


def _cursor(text: str) -> tuple[datetime, str | None]:
    """Decode a timestamp-and-id cursor, or a legacy timestamp-only cursor."""
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return _when(text), None
    if (
        isinstance(value, dict)
        and isinstance(value.get("updated"), str)
        and isinstance(value.get("id"), str)
    ):
        return _when(value["updated"]), value["id"]
    return _when(text), None


def _entry_id(entry: dict) -> str:
    """A stable tie-breaker for entries with the same update timestamp."""
    value = entry.get("id")
    if isinstance(value, str) and value:
        return value
    encoded = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _entry_time(entry: object) -> datetime | None:
    """When a feed entry was updated, or None for an entry that does not say so readably."""
    updated = entry.get("updated") if isinstance(entry, dict) else None
    try:
        when = _when(updated) if isinstance(updated, str) else None
    except ValueError:
        return None
    # A time without an offset cannot be ordered against the others.
    return when if when is not None and when.tzinfo is not None else None


def _dict(value: object) -> dict:
    """``value`` when it is a JSON object, else an empty one."""
    return value if isinstance(value, dict) else {}


def _is_permanent(exc: Exception) -> bool:
    """Whether fetching the same URL again would fail the same way."""
    if isinstance(exc, (HostNotAllowed, FeedTooLarge)):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        return 400 <= status < 500 and status not in (408, 429)
    return False


class CsafFeedSource(FeedSource):
    hosts = frozenset({WID_HOST})

    def __init__(
        self,
        feed_url: str = WID_WHITE_FEED,
        *,
        fetch=None,
        max_documents: int = MAX_DOCUMENTS_PER_SYNC,
        verifier: Callable[[bytes, bytes], str] = verify_detached,
    ) -> None:
        super().__init__(fetch)
        self.feed_url = feed_url
        self.max_documents = max_documents
        # Checks (document, signature) and returns the signer, or raises SignatureError.
        self._verify = verifier
        self.description = SourceDescription(
            name="csaf:bsi-wid-white",
            licence="unverified: check the provider's terms before export",
            attribution="BSI CERT-Bund Warn- und Informationsdienst (WID), https://wid.cert-bund.de",
            role="enrichment",
        )

    def sync(self, cursor: str | None) -> tuple[str | None, Iterator[Advisory | Rejection]]:
        body, _ = self._get(self.feed_url)
        feed = json.loads(body)
        entries = _dict(_dict(feed).get("feed")).get("entry")
        since, since_id = _cursor(cursor) if cursor else (None, None)
        pending: list[tuple[datetime, str, dict]] = []
        for entry in entries if isinstance(entries, list) else []:
            updated = _entry_time(entry)
            entry_id = _entry_id(entry) if isinstance(entry, dict) else ""
            if updated is None or (
                since is not None
                and (updated < since or (updated == since and since_id is not None and entry_id <= since_id))
            ):
                continue
            pending.append((updated, entry_id, entry))
        pending.sort(key=lambda item: (item[0], item[1]))
        batch = pending[: self.max_documents]
        next_cursor = (
            json.dumps(
                {"updated": batch[-1][2]["updated"], "id": batch[-1][1]},
                separators=(",", ":"),
            )
            if batch else cursor
        )
        return next_cursor, self._documents([entry for _updated, _entry_id, entry in batch])

    def _documents(self, batch: list[dict]) -> Iterator[Advisory | Rejection]:
        for entry in batch:
            record = str(entry.get("id") or "unnamed document")
            try:
                yield from self._document(entry, record)
            except Exception as exc:
                # A document that can never be fetched is skipped, or it would
                # stop the feed at this entry on every pass. Any other failure
                # (the network, a server error) fails the pass, which keeps the
                # cursor, so the document is tried again.
                if not _is_permanent(exc):
                    raise
                yield Rejection(record, f"cannot be fetched: {exc}"[:MAX_REASON_LENGTH])

    def _document(self, entry: dict, record: str) -> Iterator[Advisory | Rejection]:
        """The advisories of one feed entry, once its hash and signature are checked."""
        links = {
            link.get("rel"): link.get("href")
            for link in entry.get("link") or []
            if isinstance(link, dict)
        }
        if not links.get("self") or not links.get("hash"):
            yield Rejection(record, "no document or hash link in the feed")
            return
        if not links.get("signature"):
            yield Rejection(record, "no signature link in the feed")
            return
        body, _ = self._get(links["self"])
        hash_body, _ = self._get(links["hash"])
        published_hash = hash_body.decode("utf-8", errors="replace").split()
        if not published_hash or not _sha512_matches(body, published_hash[0]):
            yield Rejection(record, "sha512 does not match the published hash")
            return
        signature, _ = self._get(links["signature"])
        try:
            self._verify(body, signature)
        except SignatureError as exc:
            yield Rejection(record, str(exc))
            return
        try:
            document = json.loads(body)
        except json.JSONDecodeError:
            yield Rejection(record, "not JSON")
            return
        if not isinstance(document, dict):
            yield Rejection(record, "not a CSAF document")
            return
        yield from self._advisories(document, record)

    def _advisories(self, document: dict, record: str) -> Iterator[Advisory | Rejection]:
        tracking = _dict(_dict(document.get("document")).get("tracking"))
        doc_id = str(tracking.get("id") or record)
        current = tracking.get("current_release_date")
        initial = tracking.get("initial_release_date")
        without_cve = 0
        products = _product_index(_dict(document.get("product_tree")))
        vulnerabilities = document.get("vulnerabilities")
        for vulnerability in vulnerabilities if isinstance(vulnerabilities, list) else []:
            cve = vulnerability.get("cve") if isinstance(vulnerability, dict) else None
            if not isinstance(cve, str) or not cve.strip():
                without_cve += 1
                continue
            specs, unresolved = _affected_products(vulnerability, products)
            if unresolved:
                reason = f"{unresolved} affected products of {cve.strip()} have no product entry"
                yield Rejection(doc_id, reason[:MAX_REASON_LENGTH])
            yield Advisory(
                source=self.description.name,
                advisory_id=cve.strip(),
                published=vulnerability.get("release_date") or initial,
                modified=current,
                links=(Link(kind="document", target=doc_id),),
                severities=_csaf_severities(vulnerability),
                description=_csaf_description(vulnerability),
                weaknesses=_csaf_weaknesses(vulnerability),
                mitigations=_csaf_mitigations(vulnerability),
                product_specs=specs,
            )
        if without_cve:
            yield Rejection(doc_id, f"{without_cve} vulnerabilities without a CVE id")


@dataclass(frozen=True)
class _Product:
    """A product of the document's tree: the names its branches give it, its CPE and its version text."""

    vendor: str | None
    name: str | None
    cpe: str | None
    version: str | None


_AFFECTED_STATUSES = ("known_affected", "last_affected")


def _text(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _product_index(tree: dict) -> dict[str, _Product]:
    """Every product ID of the tree with the vendor and product names around it.

    A ``product_version`` or ``product_version_range`` branch gives the version
    text in its own name (``2.42``, ``<2.42``). Relationship entries name a
    combined product and have no vendor branch above them. The first entry of
    an ID wins.
    """
    index: dict[str, _Product] = {}
    _walk_branches(tree.get("branches"), None, None, index)
    for relationship in tree.get("relationships") or []:
        full = _dict(_dict(relationship).get("full_product_name"))
        product_id = _text(full.get("product_id"))
        if product_id is not None:
            index.setdefault(product_id, _Product(None, _text(full.get("name")), _cpe(full), None))
    return index


def _walk_branches(branches: object, vendor: str | None, product: str | None, index: dict[str, _Product]) -> None:
    for branch in branches if isinstance(branches, list) else []:
        if not isinstance(branch, dict):
            continue
        category = branch.get("category")
        name = _text(branch.get("name"))
        if category == "vendor":
            vendor = name
        elif category == "product_name":
            product = name
        # A product entry sits on a version branch (its name is the version) or on a
        # product-name branch with no version (Debian Linux, in the sample documents).
        entry = _dict(branch.get("product"))
        product_id = _text(entry.get("product_id"))
        if product_id is not None:
            version = name if category in ("product_version", "product_version_range") else None
            index.setdefault(product_id, _Product(vendor, product, _cpe(entry), version))
        _walk_branches(branch.get("branches"), vendor, product, index)


def _cpe(entry: dict) -> str | None:
    helper = _dict(entry.get("product_identification_helper"))
    return as_cpe_23(helper.get("cpe"))


def _affected_products(vulnerability: dict, products: dict[str, _Product]) -> tuple[tuple[ProductSpec, ...], int]:
    """The specifications of a vulnerability's affected products, and how many of its IDs the tree does not name."""
    status = _dict(vulnerability.get("product_status"))
    specs: list[ProductSpec] = []
    unresolved = 0
    for bucket in _AFFECTED_STATUSES:
        ids = status.get(bucket)
        for product_id in ids if isinstance(ids, list) else []:
            known = products.get(product_id) if isinstance(product_id, str) else None
            if known is None:
                unresolved += 1
                continue
            specs.append(ProductSpec(vendor=known.vendor, name=known.name, cpe=known.cpe,
                                     version=known.version, status=bucket))
    return tuple(dict.fromkeys(specs)), unresolved


def _csaf_description(vulnerability: dict) -> str | None:
    for note in vulnerability.get("notes") or []:
        text = note.get("text") if isinstance(note, dict) else None
        if isinstance(note, dict) and note.get("category") in ("description", "summary") \
                and isinstance(text, str) and text.strip():
            return text.strip()
    return None


def _csaf_weaknesses(vulnerability: dict) -> tuple[str, ...]:
    cwe = vulnerability.get("cwe")
    value = cwe.get("id") if isinstance(cwe, dict) else None
    return (value.strip(),) if isinstance(value, str) and value.strip() else ()


def _csaf_mitigations(vulnerability: dict) -> tuple[Mitigation, ...]:
    """CSAF remediations: workarounds, mitigations, vendor fixes and the statement that none exists."""
    found: list[Mitigation] = []
    for remediation in vulnerability.get("remediations") or []:
        if not isinstance(remediation, dict) or not isinstance(remediation.get("category"), str):
            continue
        text = remediation.get("details")
        found.append(Mitigation(
            kind=remediation["category"],
            text=text.strip() if isinstance(text, str) and text.strip() else None,
            url=safe_url(remediation.get("url")),
        ))
    return tuple(found)


def _csaf_severities(vulnerability: dict) -> tuple[Severity, ...]:
    """The CVSS v2, v3 and v4 scores a CSAF vulnerability states. CSAF names no primary one."""
    found: list[Severity] = []
    for score in vulnerability.get("scores") or []:
        if not isinstance(score, dict):
            continue
        for key in ("cvss_v4", "cvss_v3", "cvss_v2"):
            data = score.get(key)
            if isinstance(data, dict) and isinstance(data.get("vectorString"), str):
                base = data.get("baseScore")
                found.append(Severity(
                    vector=data["vectorString"].strip(),
                    score=float(base) if isinstance(base, (int, float)) else None,
                ))
    return tuple(found)


def _sha512_matches(body: bytes, expected: str) -> bool:
    return hashlib.sha512(body).hexdigest() == expected.lower()
