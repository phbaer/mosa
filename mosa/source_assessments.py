"""Interpret assessment fields returned by the source."""

from typing import Any

from .logic import RE_SCORE, without_historical_blocks


def _normalize_analysis_details(details: str | None) -> str:
    if not isinstance(details, str):
        return ""
    return details.strip()


def _get_analysis_details(analysis: dict[str, Any] | None) -> str:
    if not analysis:
        return ""
    return _normalize_analysis_details(
        analysis.get("analysisDetails") or analysis.get("analysis_details")
    )


def _get_analysis_state(analysis: dict[str, Any] | None) -> str:
    if not analysis:
        return "NOT_SET"
    return analysis.get("analysisState") or analysis.get("analysis_state") or "NOT_SET"


def _get_analysis_suppressed(analysis: dict[str, Any] | None) -> bool:
    if not analysis:
        return False
    if "isSuppressed" in analysis:
        return bool(analysis.get("isSuppressed"))
    return bool(analysis.get("is_suppressed", False))


def _is_incomplete_source_assessment(analysis: Any) -> bool:
    """An assessed finding whose details could not be read.

    The source always sends details for an assessed finding. A state without
    the details field means the per-finding read failed; treating that as
    "no details" would look like the source had emptied the assessment.
    """
    if not isinstance(analysis, dict):
        return False
    state = (
        analysis.get("analysisState")
        or analysis.get("analysis_state")
        or analysis.get("state")
        or "NOT_SET"
    )
    return state != "NOT_SET" and not any(
        name in analysis for name in ("analysisDetails", "analysis_details", "detail")
    )


def _source_assessment_value(analysis: Any) -> dict[str, Any]:
    """State, details, and suppression of an assessment as the source sent it."""
    if not isinstance(analysis, dict):
        analysis = {}
    return {
        "state": str(
            analysis.get("analysisState")
            or analysis.get("analysis_state")
            or analysis.get("state")
            or "NOT_SET"
        ),
        "details": str(
            analysis.get("analysisDetails") or analysis.get("analysis_details") or ""
        ),
        "suppressed": _get_analysis_suppressed(analysis),
    }


def _has_meaningful_assessment(analysis: dict[str, Any] | None) -> bool:
    return bool(_get_analysis_details(analysis))


def _mark_assessment_for_review(analysis: dict[str, Any]) -> dict[str, Any]:
    details = _get_analysis_details(analysis)
    if not details:
        return {
            "analysisState": _get_analysis_state(analysis),
            "analysisDetails": "",
            "isSuppressed": _get_analysis_suppressed(analysis),
        }

    if "[Status: Pending Review]" not in details:
        details = f"{details}\n\n[Status: Pending Review]"

    return {
        "analysisState": _get_analysis_state(analysis),
        "analysisDetails": details,
        "isSuppressed": _get_analysis_suppressed(analysis),
    }


def _extract_threadmodel_score(analysis: dict[str, Any] | None) -> float | None:
    details = _get_analysis_details(analysis)
    if not details:
        return None

    match = RE_SCORE.search(without_historical_blocks(details))
    if not match:
        return None

    try:
        return float(match.group(1))
    except ValueError:
        return None


def _threadmodel_score_changed(
    previous_analysis: dict[str, Any] | None,
    current_analysis: dict[str, Any] | None,
) -> tuple[bool, float | None, float | None]:
    previous_score = _extract_threadmodel_score(previous_analysis)
    current_score = _extract_threadmodel_score(current_analysis)
    if previous_score is None or current_score is None:
        return False, previous_score, current_score
    return previous_score != current_score, previous_score, current_score


def _mark_assessment_for_review_with_threadmodel_change(
    analysis: dict[str, Any],
    previous_score: float | None,
    current_score: float | None,
) -> dict[str, Any]:
    marked = _mark_assessment_for_review(analysis)
    if (
        previous_score is None
        or current_score is None
        or previous_score == current_score
    ):
        return marked

    details = _get_analysis_details(marked)
    change_note = f"TM rescoring changed from {previous_score} to {current_score}."
    if change_note not in details:
        details = f"{details}\n\n{change_note}"
    marked["analysisDetails"] = details
    return marked
