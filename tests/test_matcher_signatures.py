"""Detached OpenPGP checks for the WID feed (ADR 0009): real gpg, pinned keys only."""

import gzip
import os
import subprocess
from pathlib import Path

import pytest

from mosa.matcher import signatures
from mosa.matcher.signatures import (
    WID_FINGERPRINTS,
    WID_KEYRING,
    SignatureError,
    verify_detached,
)

FIXTURES = Path(__file__).parent / "fixtures" / "csaf"
WID_FPR = "986C9498388F009DF4370A7746315B9C82AFBB9F"


@pytest.fixture
def wid_document():
    return gzip.decompress((FIXTURES / "wid-sec-w-2026-3892.json.gz").read_bytes())


@pytest.fixture
def wid_signature():
    return (FIXTURES / "wid-sec-w-2026-3892.json.asc").read_bytes()


def _gpg(home, *args, input_bytes=None):
    return subprocess.run(
        ["gpg", "--batch", "--no-tty", "--homedir", str(home), *args],
        input=input_bytes, capture_output=True, check=True,
    )


@pytest.fixture
def throwaway(tmp_path):
    """A signing key made for this test: its public key, its fingerprint and a signer."""
    home = tmp_path / "gnupg"
    home.mkdir(mode=0o700)
    os.chmod(home, 0o700)
    _gpg(home, "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key", "mosa test <test@example.invalid>", "ed25519", "sign", "never")
    listing = _gpg(home, "--with-colons", "--list-keys").stdout.decode()
    fpr = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
    public = tmp_path / "public.gpg"
    public.write_bytes(_gpg(home, "--export", fpr).stdout)

    def sign(document: bytes) -> bytes:
        return _gpg(home, "--detach-sign", "--armor", "--local-user", fpr, input_bytes=document).stdout

    yield {"fpr": fpr, "public": public, "sign": sign}
    # Stop the agent that key generation started in this temporary home.
    subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"], check=False)


def test_the_wid_document_verifies_against_the_pinned_keys(wid_document, wid_signature):
    assert verify_detached(wid_document, wid_signature) == WID_FPR


def test_a_changed_document_does_not_verify(wid_document, wid_signature):
    with pytest.raises(SignatureError, match="does not verify"):
        verify_detached(wid_document + b"\n", wid_signature)


def test_a_signer_who_is_not_pinned_is_refused(throwaway, wid_document):
    signature = throwaway["sign"](wid_document)
    # Valid against its own key, but not one of the pinned WID fingerprints.
    with pytest.raises(SignatureError, match="not a pinned key"):
        verify_detached(wid_document, signature, keyring=throwaway["public"], fingerprints=WID_FINGERPRINTS)


def test_a_key_outside_the_keyring_does_not_verify(throwaway, wid_document):
    signature = throwaway["sign"](wid_document)
    with pytest.raises(SignatureError, match="does not verify"):
        verify_detached(wid_document, signature)


def test_a_pinned_signer_verifies_with_its_own_keyring(throwaway, wid_document):
    signature = throwaway["sign"](wid_document)
    fpr = verify_detached(wid_document, signature, keyring=throwaway["public"], fingerprints=frozenset({throwaway["fpr"]}))
    assert fpr == throwaway["fpr"]


def test_without_gpg_nothing_is_verified(monkeypatch, wid_document, wid_signature):
    monkeypatch.setattr(signatures.shutil, "which", lambda name: None)
    with pytest.raises(SignatureError, match="gpg is not installed"):
        verify_detached(wid_document, wid_signature)


def test_the_shipped_keyring_holds_exactly_the_pinned_keys():
    listing = subprocess.run(
        ["gpg", "--batch", "--no-default-keyring", "--keyring", str(WID_KEYRING), "--with-colons", "--list-keys"],
        capture_output=True, text=True, check=True,
    ).stdout
    primaries = {line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:")}
    assert primaries == set(WID_FINGERPRINTS)
