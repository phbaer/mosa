import ssl

import certifi
import pytest

from mosa import outbound_tls
from mosa.outbound_tls import (
    TlsTrustError,
    TrustSource,
    certificate_hint,
    ssl_context,
    trust_source,
)


@pytest.fixture(autouse=True)
def fresh_contexts():
    outbound_tls._context.cache_clear()
    yield
    outbound_tls._context.cache_clear()


def test_the_first_variable_that_is_set_names_the_bundle():
    environ = {"REQUESTS_CA_BUNDLE": "/r.pem", "CURL_CA_BUNDLE": "/c.pem"}
    assert trust_source(environ) == TrustSource("REQUESTS_CA_BUNDLE", "/r.pem")
    assert trust_source({**environ, "SSL_CERT_DIR": "/dir"}) == TrustSource("SSL_CERT_DIR", "/dir")
    assert trust_source({**environ, "SSL_CERT_DIR": "/dir", "SSL_CERT_FILE": "/s.pem"}) == TrustSource(
        "SSL_CERT_FILE", "/s.pem"
    )
    assert trust_source({"CURL_CA_BUNDLE": "/c.pem"}) == TrustSource("CURL_CA_BUNDLE", "/c.pem")


def test_an_empty_variable_is_not_set():
    assert trust_source({"SSL_CERT_FILE": " ", "REQUESTS_CA_BUNDLE": ""}).configured is False


def test_without_a_variable_the_system_store_is_trusted(monkeypatch):
    monkeypatch.setattr(outbound_tls, "_system_store_exists", lambda: True)
    assert trust_source({}) == TrustSource("system")


def test_without_a_system_store_the_shipped_bundle_is_trusted(monkeypatch):
    monkeypatch.setattr(outbound_tls, "_system_store_exists", lambda: False)
    assert trust_source({}) == TrustSource("certifi")
    context = ssl_context({})
    assert context.cert_store_stats()["x509_ca"] > 0


@pytest.mark.parametrize("variable", outbound_tls.BUNDLE_VARIABLES)
def test_every_context_verifies_the_certificate_and_the_host_name(variable):
    # A bundle file is given for each variable; a directory is tested below.
    context = ssl_context({variable: certifi.where()})

    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.cert_store_stats()["x509_ca"] > 0


def test_the_named_bundle_replaces_the_default(tmp_path):
    # One authority only: a server signed by any other is refused.
    first = certifi.contents().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
    bundle = tmp_path / "one.pem"
    bundle.write_text(first)

    context = ssl_context({"REQUESTS_CA_BUNDLE": str(bundle)})

    assert context.cert_store_stats()["x509_ca"] == 1


def test_a_directory_of_certificates_is_accepted(tmp_path):
    context = ssl_context({"REQUESTS_CA_BUNDLE": str(tmp_path)})
    assert context.verify_mode == ssl.CERT_REQUIRED


def test_a_bundle_that_does_not_exist_is_an_error_not_a_fallback(tmp_path):
    with pytest.raises(TlsTrustError, match="REQUESTS_CA_BUNDLE names .*missing.pem, which does not exist"):
        ssl_context({"REQUESTS_CA_BUNDLE": str(tmp_path / "missing.pem")})


def test_a_file_that_holds_no_certificate_is_an_error(tmp_path):
    bundle = tmp_path / "empty.pem"
    bundle.write_text("not a certificate\n")
    with pytest.raises(TlsTrustError, match="SSL_CERT_FILE names .*cannot be read as certificates"):
        ssl_context({"SSL_CERT_FILE": str(bundle)})


def test_the_same_bundle_gives_the_same_context():
    environ = {"SSL_CERT_FILE": certifi.where()}
    assert ssl_context(environ) is ssl_context(dict(environ))


def _wrapped(cause):
    try:
        try:
            raise cause
        except Exception as inner:
            raise ConnectionError("connect failed") from inner
    except ConnectionError as outer:
        return outer


def test_a_certificate_failure_says_which_authorities_were_trusted():
    failure = _wrapped(ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] self-signed certificate in certificate chain"))

    hint = certificate_hint(failure, {"REQUESTS_CA_BUNDLE": "/etc/ssl/certs/ca-certificates.crt"})

    assert hint.startswith("Trusted authorities: REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt.")
    assert "SSL_CERT_FILE, SSL_CERT_DIR, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE" in hint


def test_a_certificate_failure_is_recognised_by_its_text_too(monkeypatch):
    # HTTPX reports the failure as a ConnectError whose text names it.
    monkeypatch.setattr(outbound_tls, "_system_store_exists", lambda: True)
    failure = ConnectionError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate in certificate chain (_ssl.c:1144)")
    assert certificate_hint(failure, {}).startswith("Trusted authorities: the certificate store of the system.")


def test_another_failure_gets_no_hint():
    assert certificate_hint(_wrapped(TimeoutError("timed out")), {}) is None
    assert certificate_hint(ValueError("HTTP 404"), {}) is None
