"""Binary values in a dump record: base64 text (RFC 4648, with padding).

Records are JSON lines, so bytes that must come back unchanged (an uploaded
SBOM, whose digest is taken over its bytes) are written as base64.
"""

import base64
import binascii


def encode_blob(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decode_blob(text: str) -> bytes:
    """The bytes of a base64 value. Raises ``ValueError`` for text that is
    not base64; characters outside the alphabet are not skipped."""
    try:
        return base64.b64decode(text, validate=True)
    except binascii.Error as exc:
        raise ValueError(f"not base64: {exc}") from exc
