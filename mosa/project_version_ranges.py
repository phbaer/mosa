import re
from collections.abc import Iterable
from operator import ge, gt, le, lt

MAX_VERSION_RANGES = 32
MAX_VERSION_RANGE_LENGTH = 256
_VERSION = re.compile(r"v?[0-9]+(?:\.[0-9]+)*", re.IGNORECASE | re.ASCII)
_BOUND = re.compile(r"(<=|>=|<|>)\s*(" + _VERSION.pattern + r")", _VERSION.flags)
_OPERATORS = {"<": lt, "<=": le, ">": gt, ">=": ge}
_RANGE_ERROR = "Use one or two numeric bounds with <, <=, > or >="

VersionKey = tuple[int, ...]
VersionRange = tuple[tuple[str, VersionKey], ...]


def _version_key(label: str) -> VersionKey | None:
    if len(label) > MAX_VERSION_RANGE_LENGTH or not _VERSION.fullmatch(label):
        return None
    parts = [int(part) for part in label.lower().removeprefix("v").split(".")]
    while parts and not parts[-1]:
        parts.pop()
    return tuple(parts)


def parse_project_version_ranges(expressions: list[str]) -> tuple[VersionRange, ...]:
    if len(expressions) > MAX_VERSION_RANGES:
        raise ValueError(f"Select up to {MAX_VERSION_RANGES} project version ranges")
    ranges = []
    for expression in expressions:
        if len(expression) > MAX_VERSION_RANGE_LENGTH:
            raise ValueError(_RANGE_ERROR)
        tokens = re.split(r"\s+(?=[<>])", expression.strip())
        if len(tokens) > 2:
            raise ValueError(_RANGE_ERROR)
        bounds = []
        for token in tokens:
            match = _BOUND.fullmatch(token)
            if not match:
                raise ValueError(_RANGE_ERROR)
            operator, label = match.groups()
            key = _version_key(label)
            if key is None:
                raise ValueError(_RANGE_ERROR)
            bounds.append((operator, key))
        bounds.sort()
        if len(bounds) == 2 and bounds[0][0].startswith("<") and bounds[1][0].startswith(">"):
            (upper_op, upper), (lower_op, lower) = bounds
            if lower > upper or (lower == upper and (lower_op != ">=" or upper_op != "<=")):
                raise ValueError("The project version range is empty")
        ranges.append(tuple(bounds))
    return tuple(ranges)


def project_versions_in_ranges(labels: Iterable[str], ranges: tuple[VersionRange, ...]) -> set[str]:
    return {
        label.strip().lower()
        for label in labels
        if (key := _version_key(label.strip())) is not None
        and any(all(_OPERATORS[op](key, bound) for op, bound in bounds) for bounds in ranges)
    }
