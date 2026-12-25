"""Grant the mock sign-in's analyst and reviewer in the local stack, and give
it the team mapping that the walkthrough uses.

Signing in no longer grants access (ADR 0042). The local stack runs this
before the backend starts: it adds every user of ``user_roles.json`` next to
this file who is missing from the user directory (``USER_ROLES_PATH``,
default ``data/user_roles.json``). Entries that are there, and every other
user, stay as they are. ``newcomer`` is not seeded, so the walkthrough in
README.md has someone who waits for access.

``team_mapping.json`` is copied only when there is no team mapping yet.
"""

import json
import sys
from pathlib import Path

from mosa import logic
from mosa.settings_files import SettingsValidationError, write_settings_file
from mosa.user_access import read_directory

SEED = Path(__file__).with_name("user_roles.json")
MAPPING_SEED = Path(__file__).with_name("team_mapping.json")


def seed(path: str | None = None) -> list[str] | None:
    """The users added, or None when the directory cannot be read."""
    path = path or logic.get_user_roles_path()
    directory = read_directory(path)
    if directory is None:
        return None
    wanted = json.loads(SEED.read_text(encoding="utf-8"))
    missing = {user: entry for user, entry in wanted.items() if user not in directory}
    if missing:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        write_settings_file("user_roles", payload={**directory, **missing}, path=path)
    return sorted(missing)


def seed_team_mapping(path: str | None = None) -> bool:
    """Copy the mapping of the mock projects; False when there is one already."""
    target = Path(path or logic.get_team_mapping_path())
    if target.exists():
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(MAPPING_SEED.read_bytes())
    return True


def main() -> int:
    if seed_team_mapping():
        print(f"seed_user_roles: wrote the example team mapping to {logic.get_team_mapping_path()}")
    path = logic.get_user_roles_path()
    try:
        added = seed(path)
    except SettingsValidationError as error:
        print(f"seed_user_roles: {path} was not changed: {error}", file=sys.stderr)
        return 0
    if added is None:
        print(f"seed_user_roles: {path} is not a JSON object; nothing was seeded", file=sys.stderr)
    elif added:
        print(f"seed_user_roles: granted {', '.join(added)} in {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
