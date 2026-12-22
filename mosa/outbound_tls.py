"""The certificate authorities mosa trusts for its outbound HTTPS requests.

One rule for every client: Dependency-Track, the vulnerability feeds, the
SSVC sources and the identity provider. Certificate verification is always
on. Only the set of trusted authorities is chosen here:

1. ``SSL_CERT_FILE``, a bundle file;
2. ``SSL_CERT_DIR``, a directory of hashed certificates;
3. ``REQUESTS_CA_BUNDLE``, then ``CURL_CA_BUNDLE``, a file or a directory:
   the variables many installations already set for other tools;
4. the certificate store of the operating system, which is where an
   operator adds the authority of a TLS-inspecting proxy;
5. the bundle HTTPX ships (``certifi``), when the system has no store.

The first variable that is set decides, and its bundle replaces the default
instead of adding to it. A variable that names a path which does not exist
is an error: falling back would hide the mistake behind a certificate
failure.
"""

from __future__ import annotations

import os
import ssl
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache

import httpx

# In the order they are looked at. The first two are those HTTPX reads.
BUNDLE_VARIABLES = ("SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")

SYSTEM_STORE = "system"
CERTIFI_BUNDLE = "certifi"


class TlsTrustError(ValueError):
    """The configured bundle of certificate authorities cannot be used."""


@dataclass(frozen=True)
class TrustSource:
    """Where the trusted authorities come from: the variable that names
    them and its path, or one of the two defaults with no variable."""

    kind: str  # a name of BUNDLE_VARIABLES, SYSTEM_STORE or CERTIFI_BUNDLE
    path: str = ""

    @property
    def configured(self) -> bool:
        """Whether the operator named the bundle, as opposed to a default."""
        return self.kind in BUNDLE_VARIABLES


def _system_store_exists() -> bool:
    paths = ssl.get_default_verify_paths()
    if paths.cafile and os.path.isfile(paths.cafile):
        return True
    return bool(paths.capath and os.path.isdir(paths.capath) and os.listdir(paths.capath))


def trust_source(environ: Mapping[str, str] | None = None) -> TrustSource:
    """Which authorities the outbound clients trust, from the environment."""
    environ = os.environ if environ is None else environ
    for variable in BUNDLE_VARIABLES:
        path = (environ.get(variable) or "").strip()
        if path:
            return TrustSource(variable, path)
    return TrustSource(SYSTEM_STORE if _system_store_exists() else CERTIFI_BUNDLE)


@lru_cache(maxsize=4)
def _context(source: TrustSource) -> ssl.SSLContext:
    if not source.configured:
        if source.kind == SYSTEM_STORE:
            return ssl.create_default_context()
        # HTTPX's own default, without its reading of the environment.
        return httpx.create_ssl_context(trust_env=False)
    try:
        if os.path.isdir(source.path):
            return ssl.create_default_context(capath=source.path)
        if os.path.isfile(source.path):
            return ssl.create_default_context(cafile=source.path)
    except (OSError, ssl.SSLError) as exc:
        raise TlsTrustError(
            f"{source.kind} names {source.path}, which cannot be read as certificates: {exc}"
        ) from exc
    raise TlsTrustError(f"{source.kind} names {source.path}, which does not exist")


def ssl_context(environ: Mapping[str, str] | None = None) -> ssl.SSLContext:
    """The verifying TLS context of every outbound client. The same context
    is handed out while the environment names the same bundle; a changed
    bundle file is read at the next start."""
    return _context(trust_source(environ))


def describe(source: TrustSource) -> str:
    """The trusted authorities in words, for an error message."""
    if source.configured:
        return f"{source.kind}={source.path}"
    if source.kind == SYSTEM_STORE:
        return "the certificate store of the system"
    return "the bundle shipped with mosa"


def _is_certificate_failure(exc: BaseException | None) -> bool:
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(exc):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def certificate_hint(exc: BaseException, environ: Mapping[str, str] | None = None) -> str | None:
    """For a failed request: which authorities were trusted and how to name
    others, when the server's certificate was the reason. None otherwise.

    A TLS-inspecting proxy signs with an authority of its own, and the
    failure alone does not say which bundle was used."""
    if not _is_certificate_failure(exc):
        return None
    return (
        f"Trusted authorities: {describe(trust_source(environ))}. "
        f"Add the missing authority there, or name a bundle with one of {', '.join(BUNDLE_VARIABLES)}."
    )
