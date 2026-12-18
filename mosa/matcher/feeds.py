"""Shared plumbing for feed adapters: the one HTTP fetch, the host check before
every request, and the size bound (ADR 0009, decisions 3 and 4).

Adapters never build requests themselves. They call ``FeedSource._get``, which
checks the host against the adapter's allowlist before the injected fetcher
runs, so an adapter cannot reach a host it does not declare.
"""

from __future__ import annotations

import codecs
import gzip
import io
import json
import re
from collections.abc import Iterable, Iterator
from typing import Any

import httpx

from ..outbound_tls import ssl_context
from .advisory import Fetch, SourceDescription, check_host

USER_AGENT = "mosa-advisory-sync"
# A bulk feed is bounded: a body or a decompressed document above this is refused.
MAX_FEED_BYTES = 1024 * 1024 * 1024
MAX_RECORD_BYTES = 16 * 1024 * 1024
GUNZIP_CHUNK_BYTES = 1024 * 1024


class FeedTooLarge(ValueError):
    pass


class IntegrityError(ValueError):
    """A downloaded file does not match the hash its publisher lists."""


class DeltaUnavailable(ValueError):
    """A source cannot give the changes since a cursor, so a full read is needed."""


def fetch_https(url: str) -> tuple[bytes, str | None]:
    """GET one URL. Redirects are not followed: a redirect is an error, not a new host.
    The server's certificate is verified against the authorities of
    ``outbound_tls``.

    The body is read in chunks and refused as soon as it passes ``MAX_FEED_BYTES``,
    so a feed cannot fill the memory. The limit counts the decoded bytes: a small
    response with a compressed transfer encoding is bounded by what it expands to.
    """
    with httpx.Client(
        verify=ssl_context(),
        timeout=httpx.Timeout(120.0),
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
    ) as client, client.stream("GET", url) as response:
        response.raise_for_status()
        chunks: list[bytes] = []
        total = 0
        for chunk in response.iter_bytes():
            total += len(chunk)
            if total > MAX_FEED_BYTES:
                raise FeedTooLarge(f"the response is above the {MAX_FEED_BYTES} byte limit")
            chunks.append(chunk)
        validator = response.headers.get("etag") or response.headers.get("last-modified")
        return b"".join(chunks), validator


def gunzip_chunks(compressed: bytes, limit: int = MAX_FEED_BYTES) -> Iterator[bytes]:
    """The content of a gzip file, piece by piece, refusing one that expands above ``limit``.

    A whole NVD yearly file is about 300 MB of JSON, so it is never held in
    memory in one piece.
    """
    total = 0
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
        while chunk := stream.read(GUNZIP_CHUNK_BYTES):
            total += len(chunk)
            if total > limit:
                raise FeedTooLarge(f"the document decompresses above the {limit} byte limit")
            yield chunk


def iter_json_array(chunks: Iterable[bytes], key: str) -> Iterator[Any]:
    """The items of the first array under a key named ``key``, read one at a time.

    ``chunks`` are consecutive pieces of the UTF-8 document. Only the item being
    read is held in memory, so a document of hundreds of megabytes needs a few.
    Every chunk is consumed, also what follows the array, so a caller that
    hashes the chunks it passes in has hashed the whole document afterwards.

    Raises ``ValueError`` when the document has no such array or ends inside it,
    and ``FeedTooLarge`` when one item is above ``MAX_RECORD_BYTES``.
    """
    reader = _ChunkReader(chunks)
    array_start = re.compile(rf'"{re.escape(key)}"\s*:\s*\[')
    while (found := array_start.search(reader.text)) is None:
        if reader.pending() > MAX_RECORD_BYTES or not reader.read_more():
            raise ValueError(f"the document has no {key!r} array near its start")
    reader.position = found.end()

    decoder = json.JSONDecoder()
    while True:
        reader.skip(_BETWEEN_ITEMS)
        if reader.text.startswith("]", reader.position):
            break
        found = _item_at(decoder, reader)
        if found is None:
            if reader.pending() > MAX_RECORD_BYTES:
                raise FeedTooLarge(f"one {key!r} item is above the {MAX_RECORD_BYTES} byte limit")
            if not reader.read_more():
                raise ValueError(f"the {key!r} array is cut off or not valid JSON")
            continue
        item, reader.position = found
        yield item
    while reader.read_more():
        reader.position = len(reader.text)


def _item_at(decoder: json.JSONDecoder, reader: _ChunkReader) -> tuple[Any, int] | None:
    """The item at the reader's position and where it ends, or None while the
    text read so far does not hold all of it."""
    try:
        item, end = decoder.raw_decode(reader.text, reader.position)
    except json.JSONDecodeError:
        return None
    # An item is complete only when a separator follows: "1" at the end of the
    # text may still become "12" or "1.5e3".
    if end == len(reader.text) or reader.text[end] not in _AFTER_ITEM:
        return None
    return item, end


_BETWEEN_ITEMS = " \t\r\n,"
_AFTER_ITEM = _BETWEEN_ITEMS + "]"


class _ChunkReader:
    """The decoded text read so far and the position up to which it is used.
    Used text is dropped whenever more is read."""

    def __init__(self, chunks: Iterable[bytes]) -> None:
        self._chunks = iter(chunks)
        self._decode = codecs.getincrementaldecoder("utf-8")()
        self.text = ""
        self.position = 0

    def read_more(self) -> bool:
        """Append the next chunk. False when the document has ended."""
        chunk = next(self._chunks, None)
        if chunk is None:
            return False
        self.text = self.text[self.position:] + self._decode.decode(chunk)
        self.position = 0
        return True

    def pending(self) -> int:
        """How much text is read but not used yet."""
        return len(self.text) - self.position

    def skip(self, characters: str) -> None:
        """Move past ``characters``, reading on while the text ends in them."""
        while True:
            while self.position < len(self.text) and self.text[self.position] in characters:
                self.position += 1
            if self.position < len(self.text) or not self.read_more():
                return


class FeedSource:
    """Base for adapters: a description, an allowlist and an injectable fetcher."""

    description: SourceDescription
    hosts: frozenset[str]

    def __init__(self, fetch: Fetch | None = None) -> None:
        self._fetch = fetch or fetch_https

    def _get(self, url: str) -> tuple[bytes, str | None]:
        check_host(url, self.hosts)
        return self._fetch(url)
