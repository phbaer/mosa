"""Read-only checks on live stores with a compact, explicitly dated baseline."""
import io
import json
import logging
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from ..file_io_services import atomic_write_bytes
from ..instance_stores import resolve_instance_stores, try_lock_exclusive, unlock
from ..version import BUILD_COMMIT, VERSION
from .entities import ENTITIES
from .errors import DumpError
from .evidence_audit import snapshot_summary
from .export import export_dump, read_stable, summarize
from .sqlite_target import integrity_problems
from .verify import config_warnings, verify_dump


class _DiscardStream(io.RawIOBase):
    """Stream through the normal dump validator without retaining the archive."""

    def write(self, data):
        return len(data)


def report_path():
    return Path(resolve_instance_stores().dt_cache_dir) / ".mosa-instance-check.json"


def last_check():
    try:
        return json.loads(report_path().read_bytes())["report"]
    except FileNotFoundError:
        return None


def inventory(manifest):
    values = {}
    for name, spec in manifest["entities"].items():
        group = ENTITIES[name].group
        if group == "credentials" and not manifest["contains_credentials"]:
            continue
        if group == "source" and "source" in manifest["excluded"]:
            continue
        values[name] = [spec["records"], [part["sha256"] for part in spec["parts"]]]
    for name, spec in manifest["config"].items():
        values["config/" + name] = spec.get("sha256")
    for store in manifest["stores"]:
        values["store/" + store["name"]] = sorted({m["namespace"] for m in store["migrations"]})
    values.update({"sequence/" + key: value for key, value in manifest["cut_point"]["sequences"].items()})
    return {"at": manifest["created_at"], "values": values}


def run_check(*, against=None, checkpoint=False):
    stores = resolve_instance_stores()
    dest = report_path()
    lock = try_lock_exclusive(str(dest) + ".lock")
    if lock is None:
        raise DumpError("check", "An instance check is already running")
    try:
        previous = json.loads(dest.read_bytes()) if dest.exists() else {}
        baseline = previous.get("baseline")
        report = {"at": datetime.now(UTC).isoformat(), "version": VERSION, "build": BUILD_COMMIT,
                  "integrity": "failed", "completeness": "unverified", "differences": [],
                  "warnings": [], "errors": [], "stores": {}}
        try:
            if stores.journals():
                raise DumpError("check", "An unfinished restore requires recovery")
            for store in stores.sqlite_records:
                path = Path(store.path)
                if not path.exists():
                    report["stores"][store.name] = "absent"
                    if store.name == "main":
                        raise DumpError("check", "Main database is missing")
                    continue
                with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
                    problems = integrity_problems(db)
                    tables = {row[0] for row in db.execute(
                        "SELECT name FROM sqlite_schema WHERE type='table'"
                    )}
                    if "schema_migrations" in tables:
                        namespaces = {row[0] for row in db.execute(
                            "SELECT DISTINCT namespace FROM schema_migrations"
                        )}
                        required = {spec.table for spec in ENTITIES.values()
                                    if spec.namespace in namespaces and spec.table}
                        problems.extend(f"Missing table {name}" for name in sorted(required - tables))
                    elif store.name == "main":
                        problems.append("Main database has no migration history")
                if problems:
                    raise DumpError("check", f"{store.name}: {problems[0]}")
                report["stores"][store.name] = "ok"
            # The export machinery validates migration checksums, entity schemas,
            # references and sequences against consistent per-store snapshots.
            def inspect_snapshot(source, manifest):
                try:
                    report["evidence"] = snapshot_summary(source, manifest)
                except Exception:
                    # An optional diagnostic cannot invalidate an integrity check.
                    logging.getLogger(__name__).exception("Evidence history scan unavailable")

            with _DiscardStream() as sink:
                exported = export_dump(out="-", stdout=sink, include_access_tokens=True,
                                       stores=stores, inspect_snapshot=inspect_snapshot)
            report["warnings"] = exported.warnings + summarize(config_warnings(
                {item.name: read_stable(item.path) for item in stores.config}
            ))
            current = inventory(exported.manifest)
            report["integrity"] = "passed"
            reference = baseline
            if against is not None:
                verified = verify_dump(against, allow_unknown=False)
                if verified.errors:
                    raise DumpError("check", str(verified.errors[0]))
                reference = inventory(verified.manifest)
                report["warnings"].extend(summarize(verified.warnings))
                report["excluded"] = verified.manifest["excluded"]
            if reference:
                report["baseline_at"] = reference["at"]
                report["differences"] = [name for name, value in reference["values"].items()
                                         if name not in current["values"] or current["values"][name] != value]
                report["completeness"] = "different" if report["differences"] else "matches"
            if checkpoint or (baseline is None and not report["differences"]):
                baseline = current
        except (OSError, sqlite3.Error, DumpError, ValueError) as exc:
            if isinstance(exc, DumpError) and exc.code in {"E5", "E7"}:
                report["integrity"] = "unverified"
            report["errors"].append(str(exc))
        atomic_write_bytes(dest, json.dumps({"baseline": baseline, "report": report}).encode(), mode=0o600)
        return report
    finally:
        unlock(lock)
