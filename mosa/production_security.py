"""Deployment invariants for the published images, including direct ASGI launches."""
import os
import stat
from pathlib import Path
from urllib.parse import urlsplit

PACKAGED = Path("/etc/mosa-production").is_file()


def require_https(label, url):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None:
        raise ValueError(f"{label} must be an absolute HTTPS URL without embedded credentials")


def validate_dt_url(url: str, *, allow_http: bool = False) -> None:
    try:
        parsed = urlsplit(url)
        _ = parsed.port
    except ValueError:
        raise ValueError("Dependency-Track URL has an invalid host or port") from None
    if not parsed.hostname or parsed.scheme not in {"http", "https"}:
        raise ValueError("Dependency-Track URL must be an absolute HTTP or HTTPS URL")
    if parsed.username is not None:
        raise ValueError("Dependency-Track URL must not contain embedded credentials")
    if "?" in url or "#" in url:
        raise ValueError("Dependency-Track URL must be a base URL without a query or fragment")
    if "\\" in parsed.netloc or any(character.isspace() for character in parsed.netloc):
        raise ValueError("Dependency-Track URL has an invalid host or port")
    if parsed.scheme == "http" and not allow_http:
        raise ValueError(
            "Packaged mosa requires HTTPS for Dependency-Track. "
            "Set MOSA_DT_ALLOW_HTTP=true to allow plaintext on a trusted network."
        )


def validate_production(settings, dt_url, data_dir, *, dt_allow_http=False):
    if settings.DEV_DISABLE_AUTH:
        raise ValueError("MOSA_DEV_DISABLE_AUTH is forbidden in packaged images")
    for label, url in (
        ("MOSA_FRONTEND_URL", settings.FRONTEND_URL),
        ("OIDC authority", settings.authority),
        ("OIDC redirect URI", settings.redirect_uri),
    ):
        require_https(label, url)
    validate_dt_url(dt_url, allow_http=dt_allow_http)
    data_dir.mkdir(mode=0o700, exist_ok=True)
    metadata = data_dir.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_mode & 0o077:
        raise ValueError("The data directory must be a private directory (mode 0700)")
    os.umask(0o077)
