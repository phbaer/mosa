"""Deployment defaults, sysadmin overrides, and reversible DT attribution tags."""
import json
import logging
import os
import re
from pathlib import Path

from .access_token_services import ENABLED_VALUES, access_token_store
from .dt_text import ACTOR, AGENT_SUFFIX, HEADER, without_agent_labels


ENV = {"display": "MOSA_SHOW_ASSESSMENT_EMAILS", "export": "MOSA_EXPORT_ASSESSMENT_EMAILS"}


def settings_path() -> str:
    return str(Path(os.getenv("USER_ROLES_PATH") or "data/user_roles.json").with_name("assessment_emails.json"))


def settings_errors(value, _context=None):
    valid_keys = (set(ENV), set(ENV) | {"export_agent_label"})
    if not isinstance(value, dict) or set(value) not in valid_keys or any(type(v) is not bool for v in value.values()):
        return ["Expected boolean display, export and optional export_agent_label settings"]
    return []


def settings() -> dict[str, bool]:
    label_default = os.getenv("MOSA_EXPORT_AGENT_LABEL", "true").strip().lower() in ENABLED_VALUES
    try:
        value = json.loads(Path(settings_path()).read_bytes())
        if settings_errors(value):
            raise ValueError("Invalid assessment email settings")
    except FileNotFoundError:
        return {**{key: os.getenv(env, "").strip().lower() in ENABLED_VALUES for key, env in ENV.items()},
                "export_agent_label": label_default}
    except (OSError, ValueError):
        logging.getLogger(__name__).exception("Cannot read assessment email settings; email sharing is disabled")
        return dict.fromkeys([*ENV, "export_agent_label"], False)
    return {"export_agent_label": label_default, **value}


# Only generated team header lines carry attribution metadata. Keep user prose,
# comments, and the canonical actor IDs intact through export and source sync.
EMAIL_TAG = re.compile(r" \[mosa (?:Assessor|Reviewer) Email: [^\]\r\n]*\]")
EMAIL = re.compile(r"[^\s@\[\]\x00-\x1f\x7f]+@[^\s@\[\]\x00-\x1f\x7f]+")


def without_export_emails(text: str) -> str:
    if " Email: " not in text:
        return text
    return HEADER.sub(lambda m: EMAIL_TAG.sub("", m[0]), text)


def participant_emails(actors: list[str]) -> dict[str, str]:
    # MCP stores the token owner and agent label together in the attribution.
    subjects = {actor: AGENT_SUFFIX.sub("", actor) for actor in actors}
    emails = access_token_store.emails_for_users(sorted(set(subjects.values()) | set(actors)))
    return {actor: email for actor, owner in subjects.items()
            if (email := emails.get(actor) or emails.get(owner))}


def for_export(text: str, *, allow_emails: bool = True) -> str:
    text = without_export_emails(text)
    if "[Team:" not in text:
        return text
    policy = settings()
    if not allow_emails or not policy["export"]:
        return text if policy["export_agent_label"] else without_agent_labels(text)
    names = {actor[2] for header in HEADER.finditer(text) for actor in ACTOR.finditer(header[0])}
    if not names:
        return text
    emails = participant_emails(sorted(names))

    def annotate(actor):
        email = emails.get(actor[2])
        if not email or not email.isprintable() or not EMAIL.fullmatch(email) or email.casefold() == actor[2].casefold():
            return actor[0]
        role = "Assessor" if actor[1] == "Assessed" else "Reviewer"
        return f"{actor[0]} [mosa {role} Email: {email}]"

    annotated = HEADER.sub(lambda header: ACTOR.sub(annotate, header[0]), text)
    return annotated if policy["export_agent_label"] else without_agent_labels(annotated)
