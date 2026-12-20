"""Auditor command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .config import MAX_WORKERS, TARGET, Paths, approved_root, installation_paths
from .isolation import launch_coordinator, worker_process
from .jobs import Busy, InvalidJob, finalize, list_jobs, load_job, new_id, preview, report_file, resume, scan


def parser() -> argparse.ArgumentParser:
    arguments = argparse.ArgumentParser(prog="auditor", description="Offline audit for sensitive data and security exposures")
    commands = arguments.add_subparsers(dest="command", required=True)
    scan_command = commands.add_parser("scan", help="Start a scan and wait for its report")
    scan_command.add_argument("--root", default=str(TARGET), help="Production Target or a synthetic root under tests/fixtures")
    scan_command.add_argument("--workers", type=int, choices=range(1, MAX_WORKERS + 1), metavar=f"1–{MAX_WORKERS}")
    scan_command.add_argument("--offline", action="store_true", help="Skip model review and publish a partial report")
    for command in ("preview", "locate"):
        task = commands.add_parser(command)
        task.add_argument("--root", default=str(TARGET))
        if command == "locate":
            task.add_argument("file_id")
    status = commands.add_parser("status", help="List audits or read one audit's status")
    status.add_argument("job_id", nargs="?")
    for command in ("report", "resume", "finalize", "cancel"):
        task = commands.add_parser(command)
        task.add_argument("job_id")
    update = commands.add_parser("update-data", help="Refresh reference data from official sources")
    update.add_argument("--ecosystem", action="append", help="OSV ecosystem to refresh. Repeat for multiple.")
    commands.add_parser("clear-password", help="Remove the optional dashboard unlock password (if it was forgotten)")
    test_set = commands.add_parser("test-set", help="List the labeled examples models are qualified on")
    test_set.add_argument("--built-in", action="store_true",
                          help="Only the built-in synthetic examples (what a fresh installation uses)")
    internal = commands.add_parser("_coordinate", help=argparse.SUPPRESS)
    internal.add_argument("job_id")
    internal.add_argument("root")
    internal.add_argument("--workers", type=int)
    internal.add_argument("--offline", action="store_true")
    internal.add_argument("--skip-model-pass", action="store_true")
    internal.add_argument("--replace-previous", action="store_true")
    internal.add_argument("--fixture-workspace", type=Path)
    commands.add_parser("_qualify", help=argparse.SUPPRESS)
    for name in ("_resume", "_finalize"):
        internal = commands.add_parser(name, help=argparse.SUPPRESS)
        internal.add_argument("job_id")
        internal.add_argument("--fixture-workspace", type=Path)
    return arguments


def main() -> int:
    os.umask(0o077)
    args = parser().parse_args()
    paths = installation_paths()
    try:
        if getattr(args, "fixture_workspace", None):
            workspace = approved_root(args.fixture_workspace)
            if workspace == TARGET:
                raise ValueError("Fixture state must use a synthetic workspace")
            paths = Paths(workspace / "state", workspace / "Output", workspace / "config", workspace / "reference")
        if args.command == "scan":
            root = approved_root(args.root)
            Paths().prepare()
            job_id = new_id()
            options = ["--replace-previous"]
            if args.workers:
                options += ["--workers", str(args.workers)]
            if args.offline:
                options += ["--offline"]
            print(f"Audit ID {job_id}", flush=True)
            return launch_coordinator(["_coordinate", job_id, str(root), *options], "auditor-job-" + job_id,
                                      fixture_root=root)
        if args.command == "_coordinate":
            job = scan(paths, approved_root(args.root), args.job_id, args.workers, offline=args.offline,
                       replace_previous=args.replace_previous, skip_model_pass=args.skip_model_pass)
            print(job["status"])
            if job["report"]:
                print(report_file(paths, job))
            return 0 if job["report"] else 1
        if args.command == "status":
            job = load_job(paths, args.job_id) if args.job_id else list_jobs(paths)
            if isinstance(job, dict):
                job = {key: value for key, value in job.items() if key not in {"findings", "coverage", "members"}}
            print(json.dumps(job, indent=2))
        elif args.command == "report":
            print(report_file(paths, load_job(paths, args.job_id)))
        elif args.command in {"resume", "finalize"}:
            paths.job(args.job_id)
            return launch_coordinator(["_" + args.command, args.job_id], "auditor-job-" + args.job_id)
        elif args.command in {"_resume", "_finalize"}:
            job = (resume if args.command == "_resume" else finalize)(paths, args.job_id)
            print(job["status"])
            print(report_file(paths, job))
        elif args.command == "cancel":
            from .jobs import cancel
            cancel(paths, args.job_id)
        elif args.command == "preview":
            print(json.dumps(preview(paths, approved_root(args.root))))
        elif args.command == "locate":
            paths.prepare()
            paths.evidence_key()
            with worker_process("locate", approved_root(args.root), paths, "auditor-locate-" + new_id(),
                                file_id=args.file_id) as process:
                output, _ = process.communicate(timeout=45)
                if process.returncode or not output:
                    raise InvalidJob("File ID was not found in the selected root")
                print(output.rstrip())
        elif args.command == "_qualify":
            from .qualify import run_in_background
            return run_in_background(paths)
        elif args.command == "test-set":
            from .qualification_set import describe, synthetic_items
            from .config import BASE
            # The state copy, or one built earlier with the command-line tool (Run qualification copies it to state).
            saved = next((path for path in (paths.state / "qualification-set.json", BASE / "work" / "qualification-set.json")
                          if path.is_file()), None)
            if args.built_in or saved is None:
                if not args.built_in:
                    print("No saved test set on this installation: Run qualification uses the built-in examples below.\n")
                print(describe(synthetic_items()))
            else:
                print(f"The test set Run qualification uses on this installation ({saved}):\n")
                print(describe(json.loads(saved.read_text())))
        elif args.command == "clear-password":
            from .unlock import clear
            print("Unlock password removed. The dashboard is passwordless again." if clear(paths)
                  else "No unlock password was set.")
        elif args.command == "update-data":
            from .reference import ECOSYSTEMS, ReferenceError, refresh
            try:
                result = refresh(Paths(), args.ecosystem or list(ECOSYSTEMS))
            except ReferenceError as error:
                raise InvalidJob(str(error)) from None
            print(json.dumps(result, indent=2))
            return 0 if all(row["status"] == "installed" for row in result) else 1
        return 0
    except (Busy, InvalidJob, ValueError) as error:
        print(str(error), file=sys.stderr)
    except (OSError, TimeoutError):
        print("Local Auditor operation failed.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
