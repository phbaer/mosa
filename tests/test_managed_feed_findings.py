"""The setting that adds the feeds' findings to managed projects (ADR 0038, decision 15)."""

import pytest

from mosa import auth, managed_feed_findings
from mosa.auth import issue_session_token


@pytest.fixture
def roles_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("USER_ROLES_PATH", str(tmp_path / "roles.json"))
    monkeypatch.delenv("MOSA_MANAGED_FEED_FINDINGS", raising=False)
    return tmp_path


def test_off_by_default(roles_dir):
    assert managed_feed_findings.settings() == {"enabled": False}
    assert managed_feed_findings.enabled() is False


@pytest.mark.parametrize("value", ["1", "true", "yes", "on"])
def test_deployment_default_can_turn_it_on(roles_dir, monkeypatch, value):
    monkeypatch.setenv("MOSA_MANAGED_FEED_FINDINGS", value)
    assert managed_feed_findings.enabled() is True


def test_settings_file_overrides_the_deployment_default(roles_dir, monkeypatch):
    monkeypatch.setenv("MOSA_MANAGED_FEED_FINDINGS", "true")
    (roles_dir / "managed_feed_findings.json").write_text('{"enabled": false}')
    assert managed_feed_findings.enabled() is False


def test_unreadable_file_keeps_it_off(roles_dir, monkeypatch):
    monkeypatch.setenv("MOSA_MANAGED_FEED_FINDINGS", "true")
    (roles_dir / "managed_feed_findings.json").write_text("{not json")
    assert managed_feed_findings.enabled() is False


@pytest.mark.parametrize("value", [{}, {"enabled": "true"}, {"enabled": True, "x": 1}, [True]])
def test_invalid_documents_are_refused(value):
    assert managed_feed_findings.settings_errors(value)


def test_only_a_sysadmin_reads_and_sets_it(client, roles_dir, monkeypatch):
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "policy-admin")
    url = "/api/settings/managed-feed-findings"
    client.cookies.set("session_token", issue_session_token(auth.session_config, "reader", 0))
    assert client.get(url).status_code == 403
    assert client.put(url, json={"enabled": True}).status_code == 403
    client.cookies.set("session_token", issue_session_token(auth.session_config, "policy-admin", 0))
    assert client.get(url).json() == {"enabled": False}
    assert client.put(url, json={"enabled": "yes"}).status_code == 422
    assert client.put(url, json={"enabled": True}).json() == {"enabled": True}
    assert client.get(url).json() == {"enabled": True}
    assert client.put(url, json={"enabled": False}, headers={"If-Match": '"stale"'}).status_code == 412
    assert managed_feed_findings.enabled() is True
