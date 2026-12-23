import pytest

from mosa import main


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # The settings files resolve from the working directory, as in a deployment.
    monkeypatch.delenv("USER_ROLES_PATH")
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("MOSA_DT_CACHE_PATH", str(data / "dt_cache"))
    monkeypatch.setitem(main.app.dependency_overrides, main.get_session_user, lambda: "alice")
    return data


URL = "/api/settings/workspace-cleanup"


def test_cleanup_requires_admin(client, workspace, monkeypatch):
    monkeypatch.setattr(main, "get_user_profile", lambda _: {"sysadmin": False})
    assert client.get(URL).status_code == 403
    assert client.delete(URL + "/old-notes.txt", params={"revision": "old"}).status_code == 403


def test_lists_only_files_this_version_does_not_use(client, workspace, monkeypatch):
    monkeypatch.setattr(main, "get_user_profile", lambda _: {"sysadmin": True})
    (workspace / "user_roles.json").write_text("{}")  # resolved by this version
    (workspace / "old-notes.txt").write_text("kept by nobody")
    size = (workspace / "old-notes.txt").stat().st_size
    (workspace / ".mosa-internal").write_text("mosa's own")
    (workspace / "unused-dir").mkdir()
    (workspace / "link.txt").symlink_to(workspace / "old-notes.txt")
    [file] = client.get(URL).json()["files"]
    assert (file["id"], file["path"], file["bytes"]) == ("old-notes.txt", "data/old-notes.txt", size)


def test_removes_only_the_reviewed_version(client, workspace, monkeypatch):
    monkeypatch.setattr(main, "get_user_profile", lambda _: {"sysadmin": True})
    path = workspace / "old-notes.txt"
    path.write_text("old")
    [file] = client.get(URL).json()["files"]
    replacement = workspace / "replacement"
    replacement.write_text("new")
    replacement.replace(path)
    assert client.delete(URL + "/old-notes.txt", params={"revision": file["revision"]}).status_code == 409
    [file] = client.get(URL).json()["files"]
    assert client.delete(URL + "/old-notes.txt", params={"revision": file["revision"]}).status_code == 204
    assert not path.exists()
    assert client.get(URL).json() == {"files": []}


def test_unlisted_name_is_a_conflict(client, workspace, monkeypatch):
    monkeypatch.setattr(main, "get_user_profile", lambda _: {"sysadmin": True})
    assert client.delete(URL + "/absent.txt", params={"revision": "x"}).status_code == 409
