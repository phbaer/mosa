"""Original severity is independent of local rescoring."""

from .matcher.cvss import severity_of, valid_score

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")


def original_severity(score, fallback=None) -> str:
    """The severity of the source's own score, else the source's label, else UNKNOWN."""
    severity = severity_of(valid_score(score))
    if severity is not None:
        return severity
    label = str(fallback or "UNKNOWN").upper()
    return label if label in SEVERITIES else "UNKNOWN"


def group_original_severity(group: dict) -> str:
    if group.get("original_severity") in SEVERITIES:
        return group["original_severity"]
    # Older summaries may have an effective severity in `severity`.
    fallback = group.get("severity") if group.get("rescored_cvss") is None else None
    score = group.get("cvss_score")
    return original_severity(score if score is not None else group.get("cvss"), fallback)
