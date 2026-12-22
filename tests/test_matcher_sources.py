"""Feed adapters (ADR 0009, phase 1b/1e and 2a): integrity, cursors, rejections
and the host allowlist. Every adapter here takes an injected fetcher, so no
test reaches the network."""

import gzip
import hashlib
import io
import json
import zipfile

import pytest

from mosa.matcher import source_osv
from mosa.matcher.advisory import Advisory, HostNotAllowed, Link, Rejection
from mosa.matcher.feeds import IntegrityError
from mosa.matcher.source_csaf import WID_WHITE_FEED, CsafFeedSource
from mosa.matcher.source_nvd import NvdYearSource, parse_meta
from mosa.matcher.source_osv import OsvBulkSource


class Recorder:
    """A fake fetcher: serves the given bodies and records every URL asked for."""

    def __init__(self, bodies):
        self.bodies = bodies
        self.urls = []

    def __call__(self, url):
        self.urls.append(url)
        body, validator = self.bodies[url]
        return body, validator


def _zip(members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return buffer.getvalue()


OSV_GOOD = {
    "id": "PYSEC-2026-1",
    "aliases": ["CVE-2026-1111"],
    "affected": [{
        "package": {"ecosystem": "PyPI", "name": "lib"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}],
    }],
}


def test_osv_reads_records_and_reports_the_rest():
    body = _zip({
        "PYSEC-2026-1.json": json.dumps(OSV_GOOD),
        "broken.json": "{not json",
        "shape.json": json.dumps({"id": "X", "affected": {}}),
        "README.txt": "not a record",
    })
    recorder = Recorder({"https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip": (body, '"v1"')})
    source = OsvBulkSource("PyPI", fetch=recorder)
    cursor, items = source.sync(None)
    results = list(items)
    assert cursor == '"v1"'
    advisories = [item for item in results if isinstance(item, Advisory)]
    rejections = [item for item in results if isinstance(item, Rejection)]
    assert [a.advisory_id for a in advisories] == ["PYSEC-2026-1"]
    assert advisories[0].source == "osv:PyPI"
    assert sorted(r.record for r in rejections) == ["broken.json", "shape.json"]


def test_osv_unchanged_validator_yields_nothing():
    body = _zip({"PYSEC-2026-1.json": json.dumps(OSV_GOOD)})
    recorder = Recorder({"https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip": (body, '"v1"')})
    cursor, items = OsvBulkSource("PyPI", fetch=recorder).sync('"v1"')
    assert cursor == '"v1"'
    assert list(items) == []


def test_osv_refuses_an_oversized_record(monkeypatch):
    monkeypatch.setattr(source_osv, "MAX_RECORD_BYTES", 10)
    body = _zip({"big.json": json.dumps(OSV_GOOD)})
    recorder = Recorder({"https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip": (body, None)})
    _, items = OsvBulkSource("PyPI", fetch=recorder).sync(None)
    assert list(items) == [Rejection("big.json", "record above the size limit")]


def _nvd_feed(records):
    document = json.dumps({"vulnerabilities": [{"cve": record} for record in records]}).encode()
    meta = f"lastModifiedDate:2026-12-10T03:01:40-05:00\nsize:{len(document)}\nsha256:{hashlib.sha256(document).hexdigest()}\n"
    return document, meta.encode(), gzip.compress(document)


def test_nvd_checks_the_hash_and_marks_rejected_records_withdrawn():
    document, meta, compressed = _nvd_feed([
        {"id": "CVE-2026-2000", "published": "2026-01-01T00:00:00", "lastModified": "2026-01-02T00:00:00",
         "vulnStatus": "Analyzed"},
        {"id": "CVE-2026-2001", "published": "2026-01-01T00:00:00", "lastModified": "2026-01-03T00:00:00",
         "vulnStatus": "Rejected"},
        {"published": "2026-01-01T00:00:00"},
    ])
    base = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026"
    recorder = Recorder({f"{base}.meta": (meta, None), f"{base}.json.gz": (compressed, None)})
    source = NvdYearSource(2026, fetch=recorder)
    cursor, items = source.sync(None)
    results = list(items)
    assert cursor == hashlib.sha256(document).hexdigest()
    advisories = {a.advisory_id: a for a in results if isinstance(a, Advisory)}
    assert set(advisories) == {"CVE-2026-2000", "CVE-2026-2001"}
    assert advisories["CVE-2026-2000"].withdrawn is None
    assert advisories["CVE-2026-2001"].withdrawn == "2026-01-03T00:00:00"
    assert advisories["CVE-2026-2001"].affected == ()
    assert [r.reason for r in results if isinstance(r, Rejection)] == ["entry without a CVE id"]


def test_nvd_refuses_a_feed_that_does_not_match_its_meta():
    _document, meta, _compressed = _nvd_feed([{"id": "CVE-2026-2000"}])
    tampered = gzip.compress(b'{"vulnerabilities": []}')
    base = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026"
    recorder = Recorder({f"{base}.meta": (meta, None), f"{base}.json.gz": (tampered, None)})
    _cursor, records = NvdYearSource(2026, fetch=recorder).sync(None)
    with pytest.raises(IntegrityError):
        list(records)


def test_nvd_names_the_mismatch_only_after_the_last_record():
    # The hash covers the whole file, so the records come first and the refusal
    # last. Storing them in one transaction is what keeps them out of the index.
    _document, meta, _compressed = _nvd_feed([{"id": "CVE-2026-2000"}])
    tampered = gzip.compress(json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-2026-6666"}}]}).encode())
    base = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026"
    recorder = Recorder({f"{base}.meta": (meta, None), f"{base}.json.gz": (tampered, None)})
    _cursor, records = NvdYearSource(2026, fetch=recorder).sync(None)
    assert next(records).advisory_id == "CVE-2026-6666"
    with pytest.raises(IntegrityError):
        next(records)


def test_nvd_unchanged_meta_hash_skips_the_download():
    document, meta, _compressed = _nvd_feed([{"id": "CVE-2026-2000"}])
    digest = hashlib.sha256(document).hexdigest()
    base = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026"
    recorder = Recorder({f"{base}.meta": (meta, None)})
    cursor, items = NvdYearSource(2026, fetch=recorder).sync(digest)
    assert cursor == digest and list(items) == []
    assert recorder.urls == [f"{base}.meta"]


def test_parse_meta_reads_key_value_lines():
    assert parse_meta("sha256: ABC\nsize:12\n") == {"sha256": "ABC", "size": "12"}


def _wid_entry(doc_id, updated, body):
    base = f"https://wid.cert-bund.de/.well-known/csaf/white/2026/{doc_id.lower()}.json"
    return {
        "id": doc_id,
        "updated": updated,
        "link": [
            {"rel": "self", "href": base},
            {"rel": "hash", "href": base + ".sha512"},
            {"rel": "signature", "href": base + ".asc"},
        ],
    }, base, body


def _wid_document(doc_id, cves):
    return json.dumps({
        "document": {"tracking": {
            "id": doc_id,
            "initial_release_date": "2026-10-13T22:00:00.000Z",
            "current_release_date": "2026-12-10T23:00:00.000Z",
        }},
        "vulnerabilities": [{"cve": cve, "release_date": "2026-10-13T22:00:00.000Z"} for cve in cves],
    }).encode()


def _wid_world(documents, feed_entries_override=None, hash_for=None):
    bodies = {}
    entries = []
    for doc_id, updated, body, _cves in documents:
        entry, base, _ = _wid_entry(doc_id, updated, body)
        entries.append(entry)
        bodies[base] = (body, None)
        published = (hash_for or {}).get(doc_id, hashlib.sha512(body).hexdigest())
        bodies[base + ".sha512"] = (f"{published}  {doc_id}.json\n".encode(), None)
    feed = json.dumps({"feed": {"entry": feed_entries_override or entries}}).encode()
    for doc_id, _updated, body, _cves in documents:
        base = f"https://wid.cert-bund.de/.well-known/csaf/white/2026/{doc_id.lower()}.json"
        bodies[base + ".asc"] = (SIGNED_BY_PINNED if body in SIGNED_BODIES else b"unsigned", None)
    bodies[WID_WHITE_FEED] = (feed, None)
    return bodies


SIGNED_BY_PINNED = b"signed by a pinned key"
SIGNED_BODIES: set[bytes] = set()


def _pinned_only(document, signature):
    """A test verifier: accepts the signature the fake world gives to pinned signers only."""
    from mosa.matcher.signatures import SignatureError

    if signature != SIGNED_BY_PINNED:
        raise SignatureError("the signature does not verify against the pinned keys")
    return "986C9498388F009DF4370A7746315B9C82AFBB9F"


def test_csaf_one_advisory_per_cve_with_a_document_link():
    body = _wid_document("WID-SEC-W-2026-1", ["CVE-2026-3000", "CVE-2026-3001"])
    SIGNED_BODIES.add(body)
    bodies = _wid_world([("WID-SEC-W-2026-1", "2026-12-10T23:00:00.000+00:00", body, None)])
    recorder = Recorder(bodies)
    cursor, items = CsafFeedSource(fetch=recorder, verifier=_pinned_only).sync(None)
    results = list(items)
    assert json.loads(cursor) == {
        "updated": "2026-12-10T23:00:00.000+00:00",
        "id": "WID-SEC-W-2026-1",
    }
    advisories = [r for r in results if isinstance(r, Advisory)]
    assert [a.advisory_id for a in advisories] == ["CVE-2026-3000", "CVE-2026-3001"]
    assert all(a.links == (Link(kind="document", target="WID-SEC-W-2026-1"),) for a in advisories)
    assert advisories[0].source == "csaf:bsi-wid-white"


def test_csaf_refuses_a_document_whose_hash_does_not_match():
    body = _wid_document("WID-SEC-W-2026-2", ["CVE-2026-3002"])
    bodies = _wid_world(
        [("WID-SEC-W-2026-2", "2026-12-10T23:00:00.000+00:00", body, None)],
        hash_for={"WID-SEC-W-2026-2": "0" * 128},
    )
    SIGNED_BODIES.add(body)
    results = list(CsafFeedSource(fetch=Recorder(bodies), verifier=_pinned_only).sync(None)[1])
    assert results == [Rejection("WID-SEC-W-2026-2", "sha512 does not match the published hash")]


def test_csaf_refuses_a_document_whose_signature_does_not_verify():
    body = _wid_document("WID-SEC-W-2026-5", ["CVE-2026-3005"])
    bodies = _wid_world([("WID-SEC-W-2026-5", "2026-12-10T23:00:00.000+00:00", body, None)])
    results = list(CsafFeedSource(fetch=Recorder(bodies), verifier=_pinned_only).sync(None)[1])
    assert results == [Rejection("WID-SEC-W-2026-5", "the signature does not verify against the pinned keys")]


def test_csaf_works_through_batches_and_resumes_from_the_cursor():
    documents = [
        (f"WID-SEC-W-2026-{n}", "2026-12-02T00:00:00.000+00:00", _wid_document(f"WID-SEC-W-2026-{n}", [f"CVE-2026-40{n}0"]), None)
        for n in (1, 2, 3)
    ]
    SIGNED_BODIES.update(doc for _id, _u, doc, _c in documents)
    bodies = _wid_world(documents)
    first_cursor, first = CsafFeedSource(fetch=Recorder(bodies), max_documents=2, verifier=_pinned_only).sync(None)
    first_ids = [r.advisory_id for r in first if isinstance(r, Advisory)]
    assert first_ids == ["CVE-2026-4010", "CVE-2026-4020"]
    assert json.loads(first_cursor) == {
        "updated": "2026-12-02T00:00:00.000+00:00",
        "id": "WID-SEC-W-2026-2",
    }
    second_cursor, second = CsafFeedSource(fetch=Recorder(bodies), max_documents=2, verifier=_pinned_only).sync(first_cursor)
    second_ids = [r.advisory_id for r in second if isinstance(r, Advisory)]
    assert second_ids == ["CVE-2026-4030"]
    assert json.loads(second_cursor) == {
        "updated": "2026-12-02T00:00:00.000+00:00",
        "id": "WID-SEC-W-2026-3",
    }


def test_csaf_resumes_a_legacy_timestamp_cursor():
    updated = "2026-12-02T00:00:00.000+00:00"
    body = _wid_document("WID-SEC-W-2026-9", ["CVE-2026-4090"])
    SIGNED_BODIES.add(body)
    bodies = _wid_world([("WID-SEC-W-2026-9", updated, body, None)])

    cursor, items = CsafFeedSource(fetch=Recorder(bodies), verifier=_pinned_only).sync(updated)

    assert [item.advisory_id for item in items if isinstance(item, Advisory)] == ["CVE-2026-4090"]
    assert json.loads(cursor) == {"updated": updated, "id": "WID-SEC-W-2026-9"}


def _failing(bodies, url, status):
    """A fetcher that answers ``url`` with an HTTP error and everything else from ``bodies``."""
    import httpx

    def fetch(requested):
        if requested == url:
            request = httpx.Request("GET", requested)
            raise httpx.HTTPStatusError(f"{status}", request=request, response=httpx.Response(status, request=request))
        return bodies[requested]

    return fetch


def _two_wid_documents():
    documents = [
        (f"WID-SEC-W-2026-{n}", f"2026-12-0{n}T00:00:00.000+00:00", _wid_document(f"WID-SEC-W-2026-{n}", [f"CVE-2026-50{n}0"]), None)
        for n in (1, 2)
    ]
    SIGNED_BODIES.update(document for _id, _updated, document, _cves in documents)
    first_url = "https://wid.cert-bund.de/.well-known/csaf/white/2026/wid-sec-w-2026-1.json"
    return _wid_world(documents), first_url


def test_csaf_skips_a_document_the_provider_no_longer_has():
    bodies, first_url = _two_wid_documents()
    cursor, items = CsafFeedSource(fetch=_failing(bodies, first_url, 404), verifier=_pinned_only).sync(None)
    results = list(items)
    assert isinstance(results[0], Rejection) and results[0].record == "WID-SEC-W-2026-1"
    assert "cannot be fetched" in results[0].reason
    assert [r.advisory_id for r in results[1:]] == ["CVE-2026-5020"]
    assert json.loads(cursor) == {
        "updated": "2026-12-02T00:00:00.000+00:00",
        "id": "WID-SEC-W-2026-2",
    }


@pytest.mark.parametrize("status", [429, 500, 503])
def test_csaf_fails_the_pass_on_an_error_that_may_pass(status):
    import httpx

    bodies, first_url = _two_wid_documents()
    _cursor, items = CsafFeedSource(fetch=_failing(bodies, first_url, status), verifier=_pinned_only).sync(None)
    with pytest.raises(httpx.HTTPStatusError):
        list(items)


def test_csaf_skips_a_document_outside_the_provider_host():
    body = _wid_document("WID-SEC-W-2026-7", ["CVE-2026-3007"])
    SIGNED_BODIES.add(body)
    bodies = _wid_world([("WID-SEC-W-2026-7", "2026-12-10T23:00:00.000+00:00", body, None)])
    feed = json.loads(bodies[WID_WHITE_FEED][0])
    feed["feed"]["entry"][0]["link"][0]["href"] = "https://example.org/elsewhere.json"
    bodies[WID_WHITE_FEED] = (json.dumps(feed).encode(), None)
    recorder = Recorder(bodies)
    results = list(CsafFeedSource(fetch=recorder, verifier=_pinned_only).sync(None)[1])
    assert len(results) == 1 and isinstance(results[0], Rejection)
    assert all("example.org" not in url for url in recorder.urls)


def test_csaf_ignores_entries_and_documents_of_the_wrong_shape():
    body = b"[1, 2]"
    SIGNED_BODIES.add(body)
    bodies = _wid_world([("WID-SEC-W-2026-8", "2026-12-10T23:00:00.000+00:00", body, None)])
    feed = json.loads(bodies[WID_WHITE_FEED][0])
    feed["feed"]["entry"] += ["text", {"id": "no time"}, {"id": "bad time", "updated": "yesterday"},
                              {"id": "no offset", "updated": "2026-12-11T00:00:00"}]
    bodies[WID_WHITE_FEED] = (json.dumps(feed).encode(), None)
    cursor, items = CsafFeedSource(fetch=Recorder(bodies), verifier=_pinned_only).sync(None)
    assert list(items) == [Rejection("WID-SEC-W-2026-8", "not a CSAF document")]
    assert json.loads(cursor) == {
        "updated": "2026-12-10T23:00:00.000+00:00",
        "id": "WID-SEC-W-2026-8",
    }


def test_csaf_feed_that_is_not_an_object_yields_nothing_and_keeps_the_cursor():
    earlier = "2026-12-01T00:00:00.000+00:00"
    cursor, items = CsafFeedSource(fetch=Recorder({WID_WHITE_FEED: (b"[]", None)})).sync(earlier)
    assert (cursor, list(items)) == (earlier, [])


def test_every_built_in_source_is_enabled():
    # The WID source was disabled until its pinned keys were confirmed
    # (2026-12-15, ADR 0009).
    assert CsafFeedSource(fetch=Recorder({})).description.enabled is True
    assert OsvBulkSource("PyPI", fetch=Recorder({})).description.enabled is True


def test_no_adapter_reaches_a_host_outside_its_allowlist():
    with pytest.raises(HostNotAllowed):
        CsafFeedSource("https://example.com/feed.json", fetch=Recorder({})).sync(None)
    body = _zip({"PYSEC-2026-1.json": json.dumps(OSV_GOOD)})
    recorder = Recorder({"https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip": (body, None)})
    list(OsvBulkSource("PyPI", fetch=recorder).sync(None)[1])
    assert all(url.startswith("https://osv-vulnerabilities.storage.googleapis.com/") for url in recorder.urls)


# -- size bounds while reading (feeds.py) ------------------------------------------

def test_gunzip_refuses_a_document_that_expands_above_the_limit():
    from mosa.matcher.feeds import FeedTooLarge, gunzip_chunks

    bomb = gzip.compress(b"\0" * 5_000_000)
    assert len(bomb) < 10_000
    with pytest.raises(FeedTooLarge):
        list(gunzip_chunks(bomb, limit=1_000_000))
    assert b"".join(gunzip_chunks(gzip.compress(b"abc"), limit=3)) == b"abc"


# -- reading a large JSON array item by item (feeds.py) -----------------------------

def _pieces(document: bytes, size: int) -> list[bytes]:
    return [document[start:start + size] for start in range(0, len(document), size)]


@pytest.mark.parametrize("size", [1, 2, 3, 7, 64, 10_000])
def test_array_items_are_the_same_however_the_document_is_cut(size):
    from mosa.matcher.feeds import iter_json_array

    items = [{"cve": {"id": "CVE-1", "text": "naïve ] } \" , [ é 😀"}}, 12, -3.5e2, "x", None, True, [1, [2]], {}]
    document = json.dumps({"format": "NVD_CVE", "vulnerabilities": items, "after": [1, 2]},
                          ensure_ascii=False, indent=1).encode("utf-8")
    assert list(iter_json_array(_pieces(document, size), "vulnerabilities")) == items


def test_array_reader_consumes_the_whole_document():
    from mosa.matcher.feeds import iter_json_array

    document = b'{"vulnerabilities": [1, 2], "tail": "' + b"x" * 500 + b'"}'
    seen = []

    def chunks():
        for piece in _pieces(document, 50):
            seen.append(piece)
            yield piece

    assert list(iter_json_array(chunks(), "vulnerabilities")) == [1, 2]
    assert b"".join(seen) == document


@pytest.mark.parametrize("document, message", [
    (b'{"vulnerabilities": []}', None),
    (b'{"other": [1]}', "no 'vulnerabilities' array"),
    (b'{"vulnerabilities": [{"cve": {"id": "CVE-1"}}, {"cve": ', "cut off"),
    (b'{"vulnerabilities": [1, 2', "cut off"),
    (b'{"vulnerabilities": [1, oops]}', "cut off or not valid"),
    (b"", "no 'vulnerabilities' array"),
])
def test_array_reader_refuses_a_missing_or_cut_off_array(document, message):
    from mosa.matcher.feeds import iter_json_array

    if message is None:
        assert list(iter_json_array([document], "vulnerabilities")) == []
        return
    with pytest.raises(ValueError, match=message):
        list(iter_json_array(_pieces(document, 5), "vulnerabilities"))


def test_array_reader_refuses_one_oversized_item(monkeypatch):
    from mosa.matcher import feeds

    monkeypatch.setattr(feeds, "MAX_RECORD_BYTES", 100)
    document = json.dumps({"vulnerabilities": [{"text": "x" * 1000}]}).encode()
    with pytest.raises(feeds.FeedTooLarge):
        list(feeds.iter_json_array(_pieces(document, 40), "vulnerabilities"))


def test_fetch_stops_reading_a_response_above_the_limit(monkeypatch):
    """The body is refused while it is read, not after all of it is in memory."""
    import httpx
    import respx

    from mosa.matcher import feeds

    monkeypatch.setattr(feeds, "MAX_FEED_BYTES", 1000)
    read = []

    def body():
        for _ in range(100):
            read.append(1)
            yield b"x" * 500

    with respx.mock:
        respx.get("https://feed.example/big").mock(return_value=httpx.Response(200, content=body()))
        respx.get("https://feed.example/small").mock(
            return_value=httpx.Response(200, content=b"ok", headers={"ETag": '"v1"'}))
        respx.get("https://feed.example/moved").mock(
            return_value=httpx.Response(302, headers={"Location": "https://elsewhere.example/"}))
        with pytest.raises(feeds.FeedTooLarge):
            feeds.fetch_https("https://feed.example/big")
        assert len(read) < 10
        assert feeds.fetch_https("https://feed.example/small") == (b"ok", '"v1"')
        with pytest.raises(httpx.HTTPStatusError):
            feeds.fetch_https("https://feed.example/moved")
