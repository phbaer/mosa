"""Command line of the instance dump: ``python -m mosa.backup``.

Exit codes: 0 done (warnings go to standard error), 1 refused or failed,
2 usage error.
"""

import argparse
import getpass
import json
import logging
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .errors import DumpError

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2


def _print_err(message: str) -> None:
    print(message, file=sys.stderr)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m mosa.backup",
        description="Export, inspect, verify and restore mosa instance dumps (mosa.dump/1).",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    export = commands.add_parser("export", help="write a dump of this instance")
    target = export.add_mutually_exclusive_group()
    target.add_argument("--out", help="output file, or - for standard output")
    target.add_argument("--dir", help="directory for a new, named dump file (default MOSA_BACKUP_PATH)")
    export.add_argument("--label", default="mosa", help="file name prefix (default mosa)")
    export.add_argument(
        "--include-access-tokens",
        action="store_true",
        help="include access-token digests; the dump then contains credentials",
    )
    export.add_argument("--without-source", action="store_true", help="leave out data read from Dependency-Track")
    export.add_argument("--tmp-dir", help="directory for the database snapshots")

    inspect = commands.add_parser("inspect", help="check the container and the manifest; print a summary")
    inspect.add_argument("file")
    inspect.add_argument("--json", action="store_true", help="print the summary as JSON")

    verify = commands.add_parser("verify", help="check every record of a dump")
    verify.add_argument("file")
    verify.add_argument(
        "--deep",
        action="store_true",
        help="also stage the dump in a temporary directory and prove the round trip",
    )

    restore = commands.add_parser(
        "restore", help="restore offline or use --automated to stop and restart the backend"
    )
    restore.add_argument("file")
    restore.add_argument("--automated", action="store_true", help="request a supervised stop, restore and restart; requires --replace")
    commands.add_parser("restore-status", help="show the latest supervised restore result")
    restore.add_argument("--dry-run", action="store_true", help="check and report; change nothing")
    restore.add_argument("--replace", action="store_true", help="move the target's records aside")
    restore.add_argument("--new-instance", action="store_true", help="no backend has run here yet")
    restore.add_argument("--accept-dt-url-change", action="store_true")
    restore.add_argument("--accept-path-change", action="store_true")
    restore.add_argument(
        "--allow-unknown",
        action="store_true",
        help="drop entities and fields of a newer minor format version",
    )

    commands.add_parser("inventory", help="list available backups, restore status and the latest instance check")
    audit = commands.add_parser("audit-evidence", help="list pending and suspect evidence links in a verified dump")
    audit.add_argument("file")

    check = commands.add_parser("check-instance", help="verify the live databases and compare logical data to a baseline")
    reference = check.add_mutually_exclusive_group()
    reference.add_argument("--against", help="compare against a verified instance dump")
    reference.add_argument("--checkpoint", action="store_true", help="save the current verified inventory as the next baseline")

    prune = commands.add_parser("prune", help="delete the oldest dumps in a directory")
    prune.add_argument("dir")
    prune.add_argument("--keep", type=int, required=True, help="how many dumps to keep (at least 1)")
    prune.add_argument("--label", default="mosa", help="only dumps with this label (default mosa)")

    recover = commands.add_parser("recover", help="complete or undo an interrupted restore")
    mode = recover.add_mutually_exclusive_group(required=True)
    mode.add_argument("--resume", action="store_true")
    mode.add_argument("--abort", action="store_true")
    return parser


def _export(args: argparse.Namespace) -> int:
    from .export import export_dump

    if args.include_access_tokens:
        _print_err(
            "Warning: the dump will contain access-token digests. Anyone holding "
            "it can use those tokens against a mosa with the same data; store and "
            "encrypt it as a credential."
        )
    result = export_dump(
        out=args.out,
        directory=args.dir,
        label=args.label,
        include_access_tokens=args.include_access_tokens,
        include_source=not args.without_source,
        tmp_dir=args.tmp_dir,
    )
    for warning in result.warnings:
        _print_err(f"Warning: {warning}")
    if result.path:
        print(result.path)
    return EXIT_OK


def _summary_text(summary: dict[str, Any]) -> str:
    lines = [
        f"Dump {summary['dump_id']} ({summary['format']})",
        f"Created {summary['created_at']} by {summary['created_by']} ({summary['reason']}), "
        f"mosa {summary['mosa']['version']} ({summary['mosa']['build_commit']})",
        f"Dependency-Track: {summary['source']['dependency_track_url'] or 'unknown'}",
        f"Contains credentials: {'yes' if summary['contains_credentials'] else 'no'}",
        f"Excluded: {', '.join(summary['excluded']) or 'nothing'}",
        "Records:",
        *(f"  {name}: {count}" for name, count in summary["records"].items()),
        "Settings files:",
        *(f"  {name}: {state}" for name, state in summary["config"].items()),
    ]
    return "\n".join(lines)


def _inspect(args: argparse.Namespace) -> int:
    from .verify import inspect_dump

    summary = inspect_dump(args.file)
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(_summary_text(summary))
    for warning in summary["warnings"]:
        _print_err(f"Warning: {warning}")
    return EXIT_OK


def _verify(args: argparse.Namespace) -> int:
    from .verify import verify_dump

    if args.deep:
        from .restore import verify_deep

        deep = verify_deep(args.file)
        for warning in deep["warnings"]:
            _print_err(f"Warning: {warning}")
        print(
            f"OK: dump {deep['dump_id']}, {sum(deep['records'].values())} records, "
            "staged and read back identically"
        )
        return EXIT_OK
    result = verify_dump(args.file)
    for warning in result.warnings:
        _print_err(f"Warning: {warning}")
    if result.errors:
        for error in result.errors:
            _print_err(f"Refused: {error}")
        return EXIT_FAILED
    print(
        f"OK: dump {result.manifest['dump_id']}, "
        f"{sum(result.records.values())} records"
    )
    return EXIT_OK


def _restore(args: argparse.Namespace) -> int:
    from .restore import RestoreOptions, restore_dump

    options = RestoreOptions(
        replace=args.replace,
        new_instance=args.new_instance,
        accept_dt_url_change=args.accept_dt_url_change,
        accept_path_change=args.accept_path_change,
        allow_unknown=args.allow_unknown,
    )
    if args.automated:
        from . import maintenance
        from .export import get_backup_path

        if options != RestoreOptions(replace=True):
            raise DumpError("restore", "Automated restore requires --replace and supports same-instance restores only")
        selected = Path(args.file)
        if selected.parent != Path(".") and selected.absolute().parent != Path(get_backup_path()).absolute():
            raise DumpError("restore", "Select a file from MOSA_BACKUP_PATH")
        plan = maintenance.preview(selected.name)
        print(json.dumps(plan, indent=2), flush=True)
        if plan["refusals"]:
            return EXIT_FAILED
        if args.dry_run:
            return EXIT_OK
        job = maintenance.submit(selected.name, plan["revision"], getpass.getuser())
        print(f"Queued restore {job}", flush=True)
        while True:
            result = maintenance.latest(job)
            if result and result["state"] not in {"queued", "running", "starting"}:
                print(result["message"])
                return EXIT_OK if result["state"] == "restored" else EXIT_FAILED
            if not maintenance.supervised():
                raise DumpError("restore", "Supervisor stopped. Check restore-status and the service logs")
            time.sleep(1)
    result = restore_dump(args.file, options=options, dry_run=args.dry_run)
    for warning in result.warnings:
        _print_err(f"Warning: {warning}")
    if result.dry_run:
        print(f"Dry run of dump {result.dump_id}; nothing was changed.")
        print(f"Instance lock currently held: {'yes' if result.lock_held else 'no'}")
        print("Planned actions:")
        for action in result.actions:
            if not action["original_existed"] and not action["staged"]:
                continue
            steps = []
            if action["original_existed"]:
                steps.append(f"move {action['target']} to {action['aside']}")
            if action["staged"]:
                steps.append(f"put the restored file at {action['target']}")
            print("  " + "; ".join(steps))
        for refusal in result.refusals:
            _print_err(f"Refused: {refusal}")
        return EXIT_FAILED if result.refusals else EXIT_OK
    print(f"Restored dump {result.dump_id}: {sum(result.records.values())} records.")
    print(
        "The replaced files are kept as *.pre-restore-" + result.run_id + "; remove "
        "them once the restored instance is checked."
    )
    print(
        "Note: browser sessions stay valid only if MOSA_SESSION_SECRET_KEY is the "
        "same as on the source; access tokens exist only if the dump included them."
    )
    return EXIT_OK


def _recover(args: argparse.Namespace) -> int:
    from .restore import recover

    outcome = recover("resume" if args.resume else "abort")
    verb = "completed" if args.resume else "undone"
    print(f"Restore of dump {outcome['dump_id']} {verb}.")
    return EXIT_OK


def _prune(args: argparse.Namespace) -> int:
    from .schedule import prune_dumps

    if args.keep < 1:
        _print_err("--keep must be at least 1")
        return EXIT_USAGE
    for path in prune_dumps(args.dir, args.keep, label=args.label):
        print(f"Removed {path}")
    return EXIT_OK


def _restore_status(args):
    from .maintenance import latest

    print(json.dumps(latest(), indent=2))
    return EXIT_OK


def _check_instance(args):
    from .instance_check import run_check

    report = run_check(against=args.against, checkpoint=args.checkpoint)
    print(json.dumps(report, indent=2))
    return EXIT_FAILED if report["errors"] or report["differences"] else EXIT_OK


def _audit_evidence(args):
    from .evidence_audit import audit_evidence

    print(json.dumps(audit_evidence(args.file), indent=2))
    return EXIT_OK


def _inventory(args):
    from .maintenance import inventory

    print(json.dumps(inventory(), indent=2))
    return EXIT_OK


COMMANDS = {
    "inventory": _inventory,
    "audit-evidence": _audit_evidence,
    "check-instance": _check_instance,
    "restore-status": _restore_status,
    "prune": _prune,
    "export": _export,
    "inspect": _inspect,
    "verify": _verify,
    "restore": _restore,
    "recover": _recover,
}


def main(argv: Sequence[str] | None = None) -> int:
    log = logging.getLogger("mosa.backup")
    if not log.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(message)s"))
        log.addHandler(handler)
        log.setLevel(logging.INFO)
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:
        return EXIT_USAGE if exc.code not in (0, None) else EXIT_OK
    try:
        return COMMANDS[args.command](args)
    except DumpError as exc:
        _print_err(f"Refused: {exc}")
        return EXIT_FAILED
    except (OSError, ValueError) as exc:
        _print_err(f"Failed: {exc}")
        return EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())
