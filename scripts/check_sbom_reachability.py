"""Fail when a CycloneDX SBOM lists components its root cannot reach.

A component that no dependency path leads to from the metadata component is
usually a development-only package scanned from the wrong environment. The
check uses the same reachability as the SBOM hierarchy view (mosa/sbom_hierarchy.py).

Usage: uv run --frozen python scripts/check_sbom_reachability.py sbom/mosa-backend-cyclonedx.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mosa.sbom_hierarchy import unreachable_components  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_sbom_reachability.py <sbom.json>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    bom = json.loads(path.read_text(encoding="utf-8"))
    refs = unreachable_components(bom)
    if refs:
        print(f"{path}: {len(refs)} component(s) not reachable from the root:", file=sys.stderr)
        for ref in refs:
            print(f"  {ref}", file=sys.stderr)
        return 1
    print(f"{path}: every component is reachable from the root")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
