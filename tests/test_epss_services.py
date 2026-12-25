import gzip

import httpx
import pytest

from mosa import epss_services
from mosa.epss_services import EpssService, decompress_bounded, parse_feed

HEADER = (
    "#model_version:v2026.06.15,score_date:2026-12-19T12:00:20Z\ncve,epss,percentile\n"
)


def feed(
    rows: int = epss_services.MIN_ROWS, epss: str = "0.25", percentile: str = "0.9"
) -> str:
    body = "".join(
        f"CVE-2000-{10000 + index},{epss},{percentile}\n" for index in range(rows)
    )
    return HEADER + body


def test_parse_feed_reads_metadata_and_scores():
    meta, scores = parse_feed(feed())
    assert meta == {
        "model_version": "v2026.06.15",
        "score_date": "2026-12-19T12:00:20Z",
    }
    assert len(scores) == epss_services.MIN_ROWS
    assert scores["CVE-2000-10000"] == (0.25, 0.9)


@pytest.mark.parametrize(
    "text",
    [
        "cve,epss,percentile\nCVE-2000-1,0.1,0.1\n",  # no metadata line
        HEADER.replace("cve,epss,percentile", "cve,score,percentile")
        + "CVE-2000-1,0.1,0.1\n",
        feed(rows=epss_services.MIN_ROWS, epss="1.5"),  # out of range
        feed(rows=epss_services.MIN_ROWS, epss="nan"),
        HEADER + "CVE-2000-1,0.1,0.1\nCVE-2000-1,0.2,0.2\n",  # duplicate
        HEADER + "not-a-cve,0.1,0.1\n",
        HEADER + "CVE-2000-1,0.1\n",  # wrong column count
        HEADER + "CVE-2000-1,0.1,0.1\n",  # too small to be complete
    ],
)
def test_parse_feed_rejects_invalid_or_incomplete_feeds(text):
    with pytest.raises(ValueError):
        parse_feed(text)


def test_decompression_is_bounded(monkeypatch):
    content = gzip.compress(b"x" * 10_000)
    assert decompress_bounded(content) == "x" * 10_000
    monkeypatch.setattr(epss_services, "MAX_TEXT_BYTES", 1_000)
    with pytest.raises(ValueError):
        decompress_bounded(content)
    with pytest.raises(ValueError):
        decompress_bounded(gzip.compress(b"abc")[:-4])  # truncated


@pytest.fixture
def source(tmp_path):
    state = {"body": gzip.compress(feed().encode()), "status": 200, "calls": 0}

    def handler(request):
        state["calls"] += 1
        if state["status"] != 200:
            return httpx.Response(state["status"])
        return httpx.Response(200, content=state["body"], headers={"etag": '"v1"'})

    now = [1_800_000_000.0]
    service = EpssService(
        str(tmp_path / "epss.sqlite3"),
        transport=httpx.MockTransport(handler),
        clock=lambda: now[0],
    )
    return service, state, now


@pytest.mark.asyncio
async def test_refresh_stores_a_snapshot_and_respects_the_daily_ttl(source):
    service, state, now = source
    assert service.snapshot()["scores"] == {}
    meta = await service.refresh()
    assert meta["count"] == str(epss_services.MIN_ROWS)
    snapshot = service.snapshot()
    assert snapshot["scores"]["CVE-2000-10000"] == 0.25
    assert snapshot["model_version"] == "v2026.06.15"
    assert snapshot["error"] is None
    await service.refresh()
    assert state["calls"] == 1  # Within the TTL nothing is downloaded.
    now[0] += epss_services.TTL_SECONDS + 1
    await service.refresh()
    assert state["calls"] == 2


@pytest.mark.asyncio
async def test_failed_refresh_keeps_the_last_good_table_and_reports_it(source):
    service, state, now = source
    await service.refresh()
    before = service.snapshot()["revision"]
    state["status"] = 503
    now[0] += epss_services.TTL_SECONDS + 1
    await service.refresh()
    snapshot = service.snapshot()
    assert snapshot["error"]
    assert snapshot["scores"]["CVE-2000-10000"] == 0.25
    assert snapshot["revision"] != before or snapshot["error"]
    # Retry waits out the cooldown rather than hammering the source.
    calls = state["calls"]
    await service.refresh()
    assert state["calls"] == calls


@pytest.mark.asyncio
async def test_invalid_download_is_rejected_without_replacing_scores(source):
    service, state, now = source
    await service.refresh()
    state["body"] = gzip.compress((HEADER + "CVE-2000-1,9,0.1\n").encode())
    now[0] += epss_services.TTL_SECONDS + 1
    await service.refresh()
    assert service.snapshot()["error"]
    assert len(service.snapshot()["scores"]) == epss_services.MIN_ROWS


def _redirecting_service(tmp_path, location):
    body = gzip.compress(feed().encode())
    seen = []

    def handler(request):
        seen.append(str(request.url))
        if request.url.path.endswith("epss_scores-current.csv.gz"):
            return httpx.Response(302, headers={"location": location})
        return httpx.Response(200, content=body)

    service = EpssService(
        str(tmp_path / "epss.sqlite3"),
        transport=httpx.MockTransport(handler),
        clock=lambda: 1_800_000_000.0,
    )
    return service, seen


@pytest.mark.asyncio
async def test_refresh_follows_the_one_same_host_redirect_to_the_current_file(tmp_path):
    service, seen = _redirecting_service(tmp_path, "epss_scores-2026-12-19.csv.gz")
    await service.refresh()
    assert service.snapshot()["error"] is None
    assert len(service.snapshot()["scores"]) == epss_services.MIN_ROWS
    assert (
        seen[-1] == f"https://{epss_services.FEED_HOST}/epss_scores-2026-12-19.csv.gz"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("location", [
    "https://elsewhere.example/feed.csv.gz",
    f"http://{epss_services.FEED_HOST}/epss_scores-2026-12-19.csv.gz",
])
async def test_refresh_refuses_a_redirect_to_another_host_or_to_plain_http(tmp_path, location):
    service, seen = _redirecting_service(tmp_path, location)
    await service.refresh()
    assert service.snapshot()["error"]
    assert service.snapshot()["scores"] == {}
    assert seen == [epss_services.EPSS_URL]


def test_group_rank_takes_the_percentile_of_the_cve_with_the_highest_probability():
    from mosa.epss_services import group_epss_rank

    scores = {"CVE-2020-0001": 0.02, "CVE-2020-0002": 0.9}
    percentiles = {"CVE-2020-0001": 0.99, "CVE-2020-0002": 0.80}
    assert group_epss_rank(["CVE-2020-0001", "CVE-2020-0002"], scores, percentiles) == (0.9, 0.80)
    assert group_epss_rank(["CVE-2020-9999"], scores, percentiles) is None
