from mosa import auth
from mosa.auth import issue_session_token
from tests.helpers import grant_access


def test_ticket_requirement_is_a_site_setting_visible_in_version(client, tmp_path, monkeypatch):
    monkeypatch.setenv("USER_ROLES_PATH", str(tmp_path / "roles.json"))
    grant_access("reader")
    monkeypatch.delenv("MOSA_TICKET_REQUIRED_STATES", raising=False)
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "policy-admin")
    url = "/api/settings/ticket-required-states"
    client.cookies.set("session_token", issue_session_token(auth.session_config, "reader", 0))
    assert client.get("/api/version").json()["ticket_required_states"] == ["EXPLOITABLE", "RESOLVED", "IN_TRIAGE"]
    assert client.put(url, json={"states": ["FALSE_POSITIVE"]}).status_code == 403
    client.cookies.set("session_token", issue_session_token(auth.session_config, "policy-admin", 0))
    assert client.put(url, json={"states": ["INVALID"]}).status_code == 422
    revision = client.get(url).headers["ETag"]
    assert client.put(url, json={"states": ["FALSE_POSITIVE"]}, headers={"If-Match": revision}).status_code == 200
    assert client.get("/api/version").json()["ticket_required_states"] == ["FALSE_POSITIVE"]
    assert client.put(url, json={"states": []}, headers={"If-Match": revision}).status_code == 412
