"""Detached OpenPGP signature checks for advisory feeds (ADR 0009, decision 4).

The check runs gpg against a keyring of pinned keys only, in a private
GNUPGHOME, so nothing from the user's keyring or from the document decides who
signed it. A signature counts only when gpg reports a good signature whose
primary key fingerprint is one of the pinned ones. A missing gpg binary is a
failure, never a pass.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterable
from pathlib import Path

from .feeds import IntegrityError

RESOURCES = Path(__file__).resolve().parent.parent / "resources" / "csaf"
# The BSI CERT-Bund WID keys, as listed in the provider's provider-metadata.json.
WID_KEYRING = RESOURCES / "bsi-wid-openpgp.gpg"
WID_FINGERPRINTS = frozenset({
    "986C9498388F009DF4370A7746315B9C82AFBB9F",  # WID Contractor
    "C20AC4CD519772E17457060D98456624DBD7CF0E",  # CERT-Bund
})
GPG_TIMEOUT_SECONDS = 60


class SignatureError(IntegrityError):
    """A document's signature does not verify against a pinned key."""


def _primary_fingerprint(status_lines: Iterable[str]) -> str | None:
    """The primary key fingerprint of a good signature, or None when gpg reports no good signature."""
    good = False
    primary = None
    for line in status_lines:
        if not line.startswith("[GNUPG:] "):
            continue
        parts = line.split()
        if parts[1] == "BADSIG" or parts[1] == "ERRSIG":
            return None
        if parts[1] == "GOODSIG":
            good = True
        if parts[1] == "VALIDSIG" and len(parts) >= 12:
            # VALIDSIG ... <primary fingerprint> is the last field.
            primary = parts[-1].upper()
    return primary if good else None


def verify_detached(
    document: bytes,
    signature: bytes,
    *,
    keyring: Path = WID_KEYRING,
    fingerprints: frozenset[str] = WID_FINGERPRINTS,
) -> str:
    """Check ``signature`` over ``document``; return the primary fingerprint of the signer.

    Raises SignatureError when gpg is missing, reports no good signature, or the
    signer is not one of ``fingerprints``.
    """
    gpg = shutil.which("gpg")
    if gpg is None:
        raise SignatureError("gpg is not installed, so the signature cannot be checked")
    with tempfile.TemporaryDirectory(prefix="mosa-gpg-") as work:
        home = os.path.join(work, "gnupg")
        os.makedirs(home, mode=0o700)
        doc_path = os.path.join(work, "document")
        sig_path = os.path.join(work, "document.asc")
        Path(doc_path).write_bytes(document)
        Path(sig_path).write_bytes(signature)
        command = [
            gpg, "--batch", "--no-tty", "--homedir", home, "--no-autostart",
            "--no-default-keyring", "--keyring", str(keyring),
            "--status-fd", "1", "--verify", sig_path, doc_path,
        ]
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=GPG_TIMEOUT_SECONDS, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SignatureError(f"gpg could not check the signature: {exc}") from exc
    signer = _primary_fingerprint(result.stdout.splitlines())
    if signer is None:
        raise SignatureError("the signature does not verify against the pinned keys")
    if signer not in fingerprints:
        raise SignatureError(f"the document is signed by {signer}, which is not a pinned key")
    return signer
