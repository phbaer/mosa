"""Where the code evidence store lives.

The SQLite file also holds the tables of the retired code-analysis results.
Their migrations stay, so an existing file upgrades in order; no code reads
or writes those tables (see the coverage map in ``mosa/backup/entities.py``).
"""

import os
from pathlib import Path

# Migration namespace of the store; the migrations folder keeps its name.
CODE_EVIDENCE_MIGRATION_NAMESPACE = "code_analysis_results"


def get_code_analysis_results_path() -> str:
    configured_path = os.getenv("MOSA_CODE_ANALYSIS_RESULTS_PATH", "").strip()
    if configured_path:
        return configured_path
    return os.path.join(os.getcwd(), "data", "code_analysis_results.sqlite")


def get_code_evidence_migrations_path() -> Path:
    return Path(__file__).resolve().parent / "migrations" / "code_analysis_results"
