"""Transactional storage for derived project matches, separate from source rows."""

import json
import sqlite3
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager

Input = tuple[str, str, str]


def _encode(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


class MatchStore:
    def __init__(self, connection: Callable[[], sqlite3.Connection]):
        self.connection = connection

    def inventory(self, project: str) -> str | None:
        row = (
            self.connection()
            .execute(
                "SELECT token FROM inventory_revisions WHERE project_uuid=?",
                (project,),
            )
            .fetchone()
        )
        return row[0] if row else None

    def generation(self, project: str) -> int:
        row = (
            self.connection()
            .execute(
                "SELECT generation FROM match_generations WHERE project_uuid=?",
                (project,),
            )
            .fetchone()
        )
        return row[0] if row else 0

    @staticmethod
    def forget(connection: sqlite3.Connection, project: str) -> None:
        connection.execute(
            """INSERT INTO match_generations VALUES (?, 1)
               ON CONFLICT(project_uuid) DO UPDATE SET generation = generation + 1""",
            (project,),
        )
        for table in (
            "project_matches",
            "matched_findings",
            "match_inputs",
            "matched_identities",
        ):
            connection.execute(f"DELETE FROM {table} WHERE project_uuid=?", (project,))

    @contextmanager
    def _snapshot(self) -> Iterator[sqlite3.Connection]:
        connection = self.connection()
        if connection.in_transaction:
            yield connection
        else:
            with connection:
                connection.execute("BEGIN")
                yield connection

    def revision(self, project: str, owner: str) -> str | None:
        row = (
            self.connection()
            .execute(
                "SELECT revision FROM project_matches WHERE project_uuid=? AND owner=?",
                (project, owner),
            )
            .fetchone()
        )
        return row[0] if row else None

    def scan_counter(self, project: str, owner: str, revision: str) -> int | None:
        row = (
            self.connection()
            .execute(
                "SELECT scan_counter FROM project_matches WHERE project_uuid=? AND owner=? AND revision=?",
                (project, owner, revision),
            )
            .fetchone()
        )
        return row[0] if row else None

    def inputs(self, project: str) -> Iterator[Input]:
        yield from self.connection().execute(
            "SELECT kind, first_key, second_key FROM match_inputs WHERE project_uuid=?",
            (project,),
        )

    def advance(
        self, project: str, owner: str, previous: str, revision: str, generation: int
    ) -> bool:
        with self.connection() as connection:
            changed = connection.execute(
                """UPDATE project_matches SET revision=?
                   WHERE project_uuid=? AND owner=? AND revision=?
                   AND COALESCE((SELECT generation FROM match_generations WHERE project_uuid=?), 0)=?""",
                (revision, project, owner, previous, project, generation),
            )
            return changed.rowcount == 1

    def read(
        self, project: str, owner: str, revision: str, *, findings: bool = True
    ) -> dict | None:
        with self._snapshot() as connection:
            row = connection.execute(
                """SELECT report_json FROM project_matches
                   WHERE project_uuid=? AND owner=? AND revision=?""",
                (project, owner, revision),
            ).fetchone()
            if row is None:
                return None
            report = json.loads(row[0])
            if findings:
                report["findings"] = [
                    json.loads(payload)
                    for (payload,) in connection.execute(
                        "SELECT payload_json FROM matched_findings WHERE project_uuid=? ORDER BY position",
                        (project,),
                    )
                ]
            return {**report, "revision": revision}

    def publish(
        self,
        project: str,
        owner: str,
        revision: str,
        result: dict,
        *,
        generation: int,
        inputs: Iterable[Input],
        scan_counter: int,
        inventory: str | None = None,
    ) -> bool:
        report = _encode({k: v for k, v in result.items() if k != "findings"})
        rows = []
        for pos, finding in enumerate(result["findings"]):
            component = finding["component"]
            uuid = (
                component["uuid"]
                if owner == "direct"
                else component.get("bom-ref") or component["uuid"]
            )
            rows.append(
                (project, pos, uuid, finding["vulnerability"]["uuid"], _encode(finding))
            )
        with self.connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if self.generation(project) != generation or (
                inventory is not None and self.inventory(project) != inventory
            ):
                return False
            connection.execute(
                """INSERT INTO project_matches VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(project_uuid) DO UPDATE SET owner=excluded.owner,
                   revision=excluded.revision, report_json=excluded.report_json,
                   scan_counter=excluded.scan_counter""",
                (project, owner, revision, report, scan_counter),
            )
            connection.execute(
                "DELETE FROM matched_findings WHERE project_uuid=?", (project,)
            )
            connection.executemany(
                "INSERT INTO matched_findings VALUES (?, ?, ?, ?, ?)", rows
            )
            connection.execute(
                "DELETE FROM match_inputs WHERE project_uuid=?", (project,)
            )
            connection.executemany(
                "INSERT INTO match_inputs VALUES (?, ?, ?, ?)",
                ((project, *item) for item in inputs),
            )
            connection.executemany(
                "INSERT OR IGNORE INTO matched_identities VALUES (?, ?, ?)",
                ((project, component, vuln) for _, _, component, vuln, _ in rows),
            )
        return True

    def matched_keys(
        self, project: str, vulnerabilities: set[str]
    ) -> set[tuple[str, str, str]]:
        """Look up only the candidate identities, including prior component placements."""
        connection = self.connection()
        wanted = sorted(vulnerabilities)
        found = set()
        for start in range(0, len(wanted), 500):
            batch = wanted[start : start + 500]
            params = ",".join("?" for _ in batch)
            found.update(
                connection.execute(
                    f"""SELECT project_uuid, component_uuid, vulnerability_uuid FROM matched_identities
                    WHERE project_uuid = ? AND vulnerability_uuid IN ({params})""",
                    (project, *batch),
                )
            )
        return found
