"""Coordinator and durable, sanitized audit state."""

from __future__ import annotations

import fcntl
import json
import os
import secrets
import subprocess
import selectors
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from .config import CORPUS, CORPUS_SCOPE, FIXTURES, JOB_ID, TARGET, Paths, approved_root, read_json, write_json
from .isolation import worker_process
from .reference import describe
from .reset import clear_history
from .report import REPORT_REVISION, build_report, severity_key
from .review import ReviewRunner
from .scan_timing import add_totals, merge_windows
from .custom_rules import FILE as CUSTOM_FILE
from .tool_settings import configured_tools
from .performance import scan_workers

ACTIVE = {"Preparing", "Running", "Reviewing"}
FINISHED = {"Complete", "Incomplete", "Finalized without model review", "Canceled"}


class Busy(Exception):
    pass


class InvalidJob(Exception):
    pass


def timestamp() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def new_id() -> str:
    return secrets.token_hex(12)


@contextmanager
def locked(paths: Paths):
    descriptor = os.open(paths.state / "audit.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Busy("An audit, reference update or model qualification is active") from None
        yield
    finally:
        os.close(descriptor)


def exists(paths: Paths, job_id: str) -> bool:
    return paths.job(job_id).is_file()


def load_job(paths: Paths, job_id: str) -> dict:
    job = read_json(paths.job(job_id))
    if job is None:
        raise InvalidJob("Audit does not exist")
    return job


def list_jobs(paths: Paths):
    if not paths.jobs.exists():
        return []
    summaries = []
    for path in paths.jobs.glob("*.json"):
        if JOB_ID.fullmatch(path.stem):
            job = read_json(path)
            if job:
                summaries.append({name: job.get(name) for name in (
                    "id", "scope", "status", "started", "ended", "report", "phases",
                )})
    return sorted(summaries, key=lambda job: (datetime.fromisoformat(job["started"]), job["id"]), reverse=True)


def preview(paths: Paths, root: Path) -> dict:
    paths.prepare()
    paths.evidence_key()
    with worker_process("preview", root, paths, "auditor-preview-" + new_id()) as process:
        output, _ = process.communicate(timeout=45)
        if process.returncode or not output:
            raise InvalidJob("The offline inventory worker could not read the audit root")
        return json.loads(output)


def cancel_path(paths: Paths, job_id: str) -> Path:
    paths.job(job_id)
    return paths.state / f"cancel-{job_id}"


def cancel(paths: Paths, job_id: str) -> None:
    job = load_job(paths, job_id)
    if job["status"] not in ACTIVE:
        raise InvalidJob("This audit is no longer active")
    fd = os.open(cancel_path(paths, job_id), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    os.close(fd)


def save(paths: Paths, job: dict) -> None:
    write_json(paths.job(job["id"]), job)


def fresh_job(job_id: str, root: Path) -> dict:
    return {
        "id": job_id, "scope": "Auditor/Target" if root == TARGET else CORPUS_SCOPE if root == CORPUS else "Synthetic fixtures",
        "status": "Running", "phases": ["inventory"], "started": timestamp(), "ended": None,
        "scan_ended": None, "total_items": 0, "total_bytes": 0, "processed_items": 0,
        "processed_bytes": 0, "elapsed_seconds": 0.0, "eta_seconds": None, "report": None,
        "findings": [], "coverage": [], "members": [], "integrity": None, "durations": {},
        "errors": [], "review_batches": [], "models": {}, "references": [],
        "review_note": "AI review has not run.",
    }


def maintenance(paths: Paths, retention: int) -> None:
    for job in list_jobs(paths):
        if job["status"] in ACTIVE:
            stale = load_job(paths, job["id"])
            stale["status"] = "Incomplete"
            for batch in stale.get("review_batches", []):
                if batch["status"] == "reviewing":
                    batch["status"] = "pending"
            stale["phases"] = []
            stale["errors"].append("Coordinator stopped before publishing a report")
            stale["review_note"] = "The audit process stopped. Captured results may be incomplete."
            stale["ended"] = timestamp()
            save(paths, stale)
        if job["report"]:
            age = datetime.now().astimezone() - datetime.fromisoformat(job["started"])
            if age.days >= retention:
                old = load_job(paths, job["id"])
                path = report_file(paths, old)
                if path.exists():
                    path.unlink()
                old["report"] = None
                save(paths, old)
    for directory, pattern in ((paths.output, ".report-*.docx"), (paths.jobs, ".write-*")):
        for path in directory.glob(pattern):
            if path.is_file() and not path.is_symlink():
                path.unlink()


def report_file(paths: Paths, job: dict) -> Path:
    stamp = datetime.fromisoformat(job["started"]).strftime("%Y-%m-%d_%H%M%S")
    expected = f"Auditor-{stamp}-{job['id']}.docx"
    if job.get("report") != expected:
        raise InvalidJob("No report was published for this audit")
    return paths.output / expected


def prune_history(paths: Paths, keep: int) -> None:
    """Keep the newest audits (default 20 including the one about to start) and their reports."""
    jobs = list_jobs(paths)
    for old in jobs[max(0, keep):]:
        if old["status"] in ACTIVE:
            continue
        job = load_job(paths, old["id"])
        try:
            report_file(paths, job).unlink(missing_ok=True)
        except InvalidJob:
            pass
        paths.job(old["id"]).unlink(missing_ok=True)


def add_message(job: dict, message: dict, findings: dict, coverage: dict, contexts: dict | None = None) -> None:
    if message.get("windows"):
        merge_windows(job.setdefault("scan_windows", {}), message["windows"])
    if message.get("busy"):
        add_totals(job.setdefault("scan_busy", {}), message["busy"])
    if message.get("checked"):
        add_totals(job.setdefault("scan_checked", {}), message["checked"])
    kind = message["type"]
    if kind == "inventory":
        job["total_items"] = message["count"]
        job["total_files"] = message.get("files")
        job["total_folders"] = message.get("folders")
        job["total_bytes"] = message["bytes"]
        job["durations"]["inventory"] = message["duration"]
        job["phases"] = ["extraction", "scanning"]
    elif kind == "item":
        row = message["coverage"]
        if row["id"] not in coverage:
            job["processed_items"] += 1
            if row.get("kind") not in {"Directory", "Filesystem"}:
                job["processed_bytes"] += row["size"]
        coverage[row["id"]] = row
        job["members"].extend(message["members"])
        for item in message["findings"]:
            findings.setdefault(item["id"], item)
        # Raw review context stays in coordinator memory for local model review; it is never saved.
        if contexts is not None:
            contexts.update(message.get("contexts") or {})
    elif kind == "active":
        job["active_items"] = message.get("items") or []
    elif kind == "integrity":
        job["integrity"] = {key: message[key] for key in ("unchanged", "verified", "changes")}
        job["peak_worker_bytes"] = message.get("peak_memory_bytes")


def scan(paths: Paths, root: Path, job_id: str, workers: int | None = None, *, offline: bool = False,
         review_factory=ReviewRunner, replace_previous: bool = False,
         skip_model_pass: bool = False) -> dict:
    root = approved_root(root)
    paths.prepare()
    limits = paths.limits()
    with locked(paths):
        if exists(paths, job_id):
            raise InvalidJob("Audit ID already exists")
        paths.evidence_key()
        tool_settings = configured_tools(paths, limits).model_dump()
        # Settings → Performance, or Auto; one place caps every source of the count.
        workers = scan_workers(paths, workers)
        maintenance(paths, limits.retention_days)
        if replace_previous:
            # "New audit": the previous audits, their reports and temporary files go before the new one starts.
            clear_history(paths)
        else:
            prune_history(paths, limits.history_audits - 1)
        job = fresh_job(job_id, root)
        job["tool_settings"] = tool_settings
        if root.is_relative_to(FIXTURES):
            job["fixture_root"] = str(root.relative_to(FIXTURES))
        job["model_review_requested"] = not (offline or skip_model_pass)
        job["references"] = describe(paths, limits.reference_max_age_days)
        save(paths, job)
        started = time.monotonic()
        coverage: dict = {}
        findings: dict = {}
        contexts: dict = {}
        canceled = False
        runner = None if offline or skip_model_pass else review_factory(paths, job)
        if runner is not None:
            runner.contexts = contexts
        try:
            with worker_process("scan", root, paths, "auditor-scan-" + job_id, workers=workers,
                                tool_settings=tool_settings, custom_patterns=paths.state / CUSTOM_FILE) as process:
                with selectors.DefaultSelector() as selector:
                    assert process.stdout is not None
                    fd = process.stdout.fileno()
                    selector.register(fd, selectors.EVENT_READ)
                    pending = b""
                    saved = started
                    while True:
                        if cancel_path(paths, job_id).exists():
                            canceled = True
                            break
                        if selector.select(0.2):
                            data = os.read(fd, 65536)
                            if not data:
                                if pending:
                                    raise ValueError("Truncated worker output")
                                break
                            messages = (pending + data).split(b"\n")
                            pending = messages.pop()
                            if len(pending) > 64 * 1024**2:
                                raise ValueError("Worker message limit exceeded")
                            for wire in messages:
                                message = json.loads(wire)
                                add_message(job, message, findings, coverage, contexts)
                                if job.get("first_high_seconds") is None and any(
                                    item["severity"] in {"critical", "high"} for item in message.get("findings", [])
                                ):
                                    job["first_high_seconds"] = time.monotonic() - started
                        now = time.monotonic()
                        if now - saved >= 0.5:
                            if runner and job["phases"] != ["inventory"]:
                                runner.preliminary(findings)
                                job["phases"] = ["extraction", "scanning"]
                                if not runner.preflight_done or runner.pending:
                                    job["phases"].append("model review")
                            snapshot(job, findings, coverage, started)
                            save(paths, job)
                            saved = now
                    if not canceled and process.wait(timeout=5):
                        job["errors"].append("The isolated scanner stopped before finishing")
        except (OSError, ValueError, TimeoutError, subprocess.TimeoutExpired):
            job["errors"].append("Scanner launch or worker communication failed")
        job["scan_ended"] = timestamp()
        job["active_items"] = []
        snapshot(job, findings, coverage, started)
        job["durations"]["extraction and scanning"] = max(0.0, job["elapsed_seconds"] - job["durations"].get("inventory", 0.0))
        job["eta_seconds"] = None
        job["status"] = "Canceled" if canceled else "Incomplete"
        if canceled:
            job["review_note"] = "Scan canceled. Deterministic results are partial."
            if runner:
                runner.close()
        else:
            postprocess(paths, job, findings, root, contexts, limits)
        if canceled:
            pass
        elif runner:
            run_review(paths, job, findings, runner)
        else:
            job["review_note"] = "Offline deterministic scan. Model review was not requested."
            if skip_model_pass and job["integrity"] is not None and not job["errors"]:
                job["status"] = "Finalized without model review"
        cancel_path(paths, job_id).unlink(missing_ok=True)
        return publish(paths, job, limits.details_per_category)


def postprocess(paths: Paths, job: dict, findings: dict, root: Path, contexts: dict, limits) -> None:
    """Deterministic steps after the scan: operator suppressions, then deep database inspection."""
    from .suppress import apply_suppressions

    job["post_step"] = "Applying your false-positive rules"
    save(paths, job)
    apply_suppressions(paths, job, findings)
    job["post_step"] = None
    if limits.deep_database:
        try:
            from .deepdb import deep_pass

            deep_pass(paths, job, findings, root, contexts, limits)
        except ImportError:
            pass
    job["findings"] = sorted(findings.values(), key=severity_key)


def run_review(paths: Paths, job: dict, findings: dict, runner: ReviewRunner) -> None:
    flag = cancel_path(paths, job["id"])
    job["model_review_requested"] = True
    job["status"] = "Reviewing"
    job["review_started"] = timestamp()
    job["review_note"] = "Reviewing saved findings." if job.get("report") else "Reviewing detected findings."
    job["phases"] = ["model review"]
    last_write = 0.0

    def update(force: bool = False):
        nonlocal last_write
        now = time.monotonic()
        if force or now - last_write >= 0.4:
            job["findings"] = sorted(findings.values(), key=severity_key)
            save(paths, job)
            last_write = now

    try:
        completed = runner.finish(findings, update, flag.exists)
    finally:
        runner.close()
    job["findings"] = sorted(findings.values(), key=severity_key)
    if flag.exists():
        job["status"] = "Canceled"
        job["review_note"] = "Model review canceled. Captured findings and reviews are included."
    elif completed and job.get("integrity") is not None and not job["errors"]:
        job["status"] = "Complete"
        job["review_note"] = job.get("review_summary") or "Model review and cross-file correlation completed."
    else:
        job["status"] = "Incomplete"
        job["review_note"] = ((job.get("review_summary") or "") + " Model review or input scanning did not complete. Captured results are included.").strip()


def resume(paths: Paths, job_id: str, *, review_factory=ReviewRunner) -> dict:
    paths.prepare()
    with locked(paths):
        maintenance(paths, paths.limits().retention_days)
        job = load_job(paths, job_id)
        if job["status"] not in {"Incomplete", "Canceled"} or not job["scan_ended"]:
            raise InvalidJob("This audit has no captured scan eligible for model review")
        findings = {finding["id"]: finding for finding in job["findings"]}
        cancel_path(paths, job_id).unlink(missing_ok=True)
        runner = review_factory(paths, job)
        runner.contexts = resume_contexts(paths, job, findings)
        run_review(paths, job, findings, runner)
        cancel_path(paths, job_id).unlink(missing_ok=True)
        return publish(paths, job, paths.limits().details_per_category)


def resume_contexts(paths: Paths, job: dict, findings: dict) -> dict:
    """Ask an offline worker to re-read the files whose groups still need model review."""
    from .evidence_source import query_source
    from .judge import needs_context

    files = sorted({group["file_id"] for group in findings.values() if needs_context(group)
                    and not (group.get("model_review") and not group["model_review"].get("error"))})
    if not files:
        return {}
    collected: dict = {}
    for start in range(0, len(files), 400):
        try:
            result = query_source("contexts", job, TARGET, paths, {file_id: [] for file_id in files[start:start + 400]}, 620)
        except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
            job["errors"].append("Review context could not be re-read; resumed review used masked evidence only")
            return collected
        collected.update(result if isinstance(result, dict) else {})
    return collected


def snapshot(job: dict, findings: dict, coverage: dict, started: float) -> None:
    job["findings"] = sorted(findings.values(), key=severity_key)
    job["coverage"] = sorted(coverage.values(), key=lambda row: (row["path"], row["id"]))
    job["elapsed_seconds"] = elapsed = time.monotonic() - started
    processed = job["processed_items"]
    remaining = job["total_items"] - processed
    if processed >= 5 and elapsed >= 1 and remaining > 0:
        # Large files take longer than small ones, so weight the estimate by the share of data read.
        items = processed / job["total_items"]
        data = job["processed_bytes"] / job["total_bytes"] if job.get("total_bytes") else items
        done = 0.7 * data + 0.3 * items
        if done > 0:
            job["eta_seconds"] = round(elapsed * (1 - done) / done)


def compare_previous(paths: Paths, job: dict) -> None:
    from .findings import comparison

    earlier = [item for item in list_jobs(paths) if item["scope"] == job["scope"] and item["id"] != job["id"]
               and datetime.fromisoformat(item["started"]) < datetime.fromisoformat(job["started"]) and item["status"] not in ACTIVE]
    for candidate in earlier[:1]:
        try:
            previous = load_job(paths, candidate["id"])
        except (InvalidJob, ValueError):
            return
        if not any("verdict" in item for item in previous["findings"][:20]) and previous["findings"]:
            return
        result = comparison(job["findings"], previous["findings"])
        if result:
            job["comparison"] = {**result, "previous_id": previous["id"], "previous_started": previous["started"]}


def publish(paths: Paths, job: dict, details_per_category: int) -> dict:
    try:
        compare_previous(paths, job)
    except (OSError, ValueError, KeyError):
        pass
    job["phases"] = ["report"]
    job["ended"] = timestamp()
    job["report_progress"] = {"done": 0, "total": 0, "step": "Preparing the report"}
    save(paths, {**job, "status": "Running", "report": None})
    started = time.monotonic()
    last = [0.0]

    def progress(done: int, total: int, step: str) -> None:
        job["report_progress"] = {"done": done, "total": total, "step": step}
        if time.monotonic() - last[0] >= 0.4 or done >= total:
            last[0] = time.monotonic()
            save(paths, {**job, "status": "Running", "report": None})

    try:
        job["report"] = build_report(job, paths.output, details_per_category, progress)
        job["report_revision"] = REPORT_REVISION
    except (OSError, ValueError, MemoryError):
        job["report"] = None
        job["status"] = "Incomplete"
        job["errors"].append("Report generation failed")
    job["durations"]["report"] = time.monotonic() - started
    job["phases"] = []
    save(paths, job)
    return job


def finalize(paths: Paths, job_id: str) -> dict:
    paths.prepare()
    with locked(paths):
        job = load_job(paths, job_id)
        if job["status"] not in {"Incomplete", "Finalized without model review"}:
            raise InvalidJob("Only an incomplete audit can be finalized without model review")
        job["status"] = "Finalized without model review"
        job["review_note"] = "Operator finalized without completing model review. Deterministic findings and any completed reviews are included."
        return publish(paths, job, paths.limits().details_per_category)
