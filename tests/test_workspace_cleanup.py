from pathlib import Path

import pytest

from mosa import main


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("MOSA_DT_CACHE_PATH", str(data / "dt_cache"))
    for name in ("TMRESCORE_CACHE", "AUTO_ANALYSIS_GUIDANCE", "CODE_ANALYSIS_RESULTS"):
        monkeypatch.delenv(f"MOSA_{name}_PATH", raising=False)
    monkeypatch.setitem(main.app.dependency_overrides, main.get_session_user, lambda: "alice")
    return data


URL = "/api/settings/workspace-cleanup"


def test_cleanup_requires_admin_for_inspection_and_removal(client, workspace, monkeypatch):
    monkeypatch.setattr(main, "get_user_profile", lambda _: {"sysadmin": False})
    assert client.get(URL).status_code == 403
    assert client.delete(URL + "/guidance", params={"revision": "old"}).status_code == 403


def test_cleanup_only_removes_previewed_version(client, workspace, monkeypatch):
    monkeypatch.setattr(main, "get_user_profile", lambda _: {"sysadmin": True})
    path = workspace / "tmrescore_proposals.json"
    path.write_text("{}")
    evidence = workspace / "code_analysis_results.sqlite"
    evidence.write_bytes(b"evidence")
    (workspace / "auto_analysis_guidance.json").symlink_to(evidence)
    (workspace / "unrelated.json").write_text("{}")
    result = client.get(URL)
    assert result.status_code == 200
    [file] = result.json()["files"]
    assert (file["id"], file["path"], file["bytes"]) == ("proposals", "data/" + path.name, 2)
    replacement = workspace / "replacement"
    replacement.write_text('{"updated":true}')
    replacement.replace(path)
    assert client.delete(URL + "/proposals", params={"revision": file["revision"]}).status_code == 409
    assert path.exists()
    [file] = client.get(URL).json()["files"]
    assert client.delete(URL + "/proposals", params={"revision": file["revision"]}).status_code == 204
    assert not path.exists()
    assert evidence.read_bytes() == b"evidence"
    assert client.get(URL).json() == {"files": []}
    assert client.delete(URL + "/unrelated.json", params={"revision": "anything"}).status_code == 404


def test_active_path_collision_and_sqlite_sidecars_are_excluded(client, workspace, monkeypatch):
    monkeypatch.setattr(main, "get_user_profile", lambda _: {"sysadmin": True})
    path = workspace / "tmrescore_proposals.json"
    monkeypatch.setenv("TEAM_MAPPING_PATH", str(path))
    path.write_text("{}")
    diagnostics = workspace / "code_analysis_results.sqlite.diagnostics.sqlite"
    diagnostics.touch()
    Path(str(diagnostics) + "-wal").touch()
    assert client.get(URL).json() == {"files": []}


def test_replacement_during_removal_is_retained(workspace, monkeypatch):
    from mosa import workspace_cleanup as cleanup

    name = "tmrescore_proposals.json"
    path = workspace / name
    path.write_text("{}")
    [preview] = cleanup.list_artifacts()
    rename = cleanup.os.rename

    def replace_before_move(src, dst, **kwargs):
        replacement = workspace / "replacement"
        replacement.write_text("new content")
        replacement.replace(path)
        rename(src, dst, **kwargs)

    monkeypatch.setattr(cleanup.os, "rename", replace_before_move)
    with pytest.raises(cleanup.CleanupConflict, match="Recover the retained entry"):
        cleanup.remove_artifact("proposals", preview["revision"])
    [retained] = workspace.glob(".mosa-cleanup/*-" + name)
    assert retained.read_text() == "new content"
