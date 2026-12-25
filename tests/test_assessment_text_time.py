"""Assessment text is read in time that grows with its length.

The text comes from users and agents, and it is read again at every later
load. A pattern whose time grows with the square of the length stalled the
backend: 60,000 characters took more than 20 seconds.
"""

import random
import re
import time

import pytest

from mosa import logic
from mosa.assessment_model import parse_assessment, render_assessment, without_tags
from mosa.assessment_outbox_services import _REVIEW_MARKER
from mosa.assessment_services import _PENDING_MARKER_RE, _normalize_analysis_details

LENGTH = 40_000
# Every reader took more than 4 seconds for at least one of these before.
# Now each takes a few hundredths of a second.
LIMIT_SECONDS = 2


def _process(text: str) -> None:
    logic.process_assessment_details(
        text, "user", "REVIEWER", team="T", existing_details="--- [Team: T] [State: NOT_SET] ---\nx"
    )


def _parse(text: str) -> None:
    logic._parse_assessment_blocks_uncached(f"--- [Team: T] ---\n{text}\n--- [Team: B] ---\ny")


READERS = {
    "save": _process,
    "parse": _parse,
    "fields": lambda text: parse_assessment("NOT_SET", text, False),
    "render": lambda text: render_assessment(
        {"free_text": text, "teams": [{"team": "T", "state": "NOT_SET", "details": text}]}
    ),
    "compare": _normalize_analysis_details,
    "pending marker": lambda text: _PENDING_MARKER_RE.sub("", text),
    "outbox marker": lambda text: _REVIEW_MARKER.sub("", text),
}


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize(
    "piece", ["--a", "-", " ", "\n", "[Team:", "[Rescored Vector:", "---[Team:", "---[Team:a]", "---[Team:\n"]
)
def test_repeated_pieces_are_read_quickly(reader, piece):
    text = piece * (LENGTH // len(piece)) + "x x"
    started = time.perf_counter()
    READERS[reader](text)
    assert time.perf_counter() - started < LIMIT_SECONDS


def _texts(pieces: list[str]):
    source = random.Random(20261225)
    for _ in range(20_000):
        yield "".join(source.choices(pieces, k=source.randint(1, 14)))


def test_signatures_are_removed_as_before():
    slow = re.compile(r"--\s*\S+\s*$", re.MULTILINE)
    for text in _texts(["-", "--", "a", "b-", " ", "\n", "\t", "\n\n", "--user"]):
        assert logic.without_signatures(text) == slow.sub("", text), text


def test_team_headers_are_found_as_before():
    across_lines = "---[Team:---\n [Team: a] ---"
    assert len(list(logic._team_headers(across_lines))) == 1
    for text in _texts(["---", "-", " ", "\n", "[Team:", "[Team: a]", "[x]", "]", "[", "a"]):
        found = [match.span() for match in logic._team_headers(text)]
        assert found == [match.span() for match in logic.HEADER_PATTERN.finditer(text)], text


def test_tags_and_markers_are_removed_as_before():
    pattern = r"\[(?:Team|Date):\s*[^\]]*\]"
    marker = re.compile(r"\s*\[Status: Pending Review\]", re.IGNORECASE)
    for text in _texts(["[Team: ", "[Date:", "]", "a", " ", "\n", "[Status: Pending Review]", "["]):
        assert without_tags(pattern, text) == re.sub(pattern, "", text), text
        assert _PENDING_MARKER_RE.sub("", text) == marker.sub("", text), text
