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


def validate_production(settings, dt_url, data_dir):
    if settings.DEV_DISABLE_AUTH:
        raise ValueError("MOSA_DEV_DISABLE_AUTH is forbidden in packaged images")
    for label, url in (
        ("MOSA_FRONTEND_URL", settings.FRONTEND_URL),
        ("OIDC authority", settings.authority),
        ("OIDC redirect URI", settings.redirect_uri),
        ("Dependency-Track URL", dt_url),
    ):
        require_https(label, url)
    data_dir.mkdir(mode=0o700, exist_ok=True)
    metadata = data_dir.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_mode & 0o077:
        raise ValueError("The data directory must be a private directory (mode 0700)")
    os.umask(0o077)
