from types import SimpleNamespace

import pytest

from mosa.production_security import validate_production


@pytest.fixture
def settings():
    return SimpleNamespace(DEV_DISABLE_AUTH=False, FRONTEND_URL="https://mosa.example",
                           authority="https://login.example", redirect_uri="https://mosa.example/callback")


@pytest.mark.parametrize("key", ["DEV_DISABLE_AUTH", "FRONTEND_URL", "authority", "redirect_uri", "dt"])
def test_packaged_configuration_refuses_unsafe_settings(settings, tmp_path, key):
    dt = "https://dt.example"
    if key == "dt":
        dt = "http://dt.example"
    else:
        setattr(settings, key, True if key == "DEV_DISABLE_AUTH" else "http://public.example")
    with pytest.raises(ValueError):
        validate_production(settings, dt, tmp_path)


def test_private_storage_required(settings, tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr("mosa.production_security.os.umask", calls.append)
    tmp_path.chmod(0o755)
    with pytest.raises(ValueError, match="private directory"):
        validate_production(settings, "https://dt.example", tmp_path)
    tmp_path.chmod(0o700)
    validate_production(settings, "https://dt.example", tmp_path)
    assert calls == [0o077]


def test_packaged_auth_rejects_plaintext_discovered_endpoint(monkeypatch):
    import asyncio
    from unittest.mock import AsyncMock

    from mosa import auth

    client = SimpleNamespace(load_server_metadata=AsyncMock(return_value={
        "token_endpoint": "http://plain.example/token",
    }))
    monkeypatch.setattr(auth.production_security, "PACKAGED", True)
    monkeypatch.setattr(auth, "get_oidc_client", lambda: client)
    with pytest.raises(ValueError, match="token_endpoint"):
        asyncio.run(auth._login_client())
