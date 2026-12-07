"""Translate durable audit counters into progress for active stages."""

from datetime import datetime, timedelta, timezone

from .schemas import CompletedRuleStep, RuleToolDetail, StageComponent, StageProgress

RULE_STAGES = {
    "Input inventory": "inventory",
    "File extraction": "extraction",
    "Rules-based scan": "rules",
    "Source integrity check": "integrity",
}
RULE_TOOLS = (
    ("builtin", "Auditor built-in rules", "Check identifiers, exposure and insecure configurations."),
    ("gitleaks", "Gitleaks", "Looks for credential patterns."),
    ("detect-secrets", "Detect-secrets", "Looks for credential patterns."),
    ("presidio", "Microsoft Presidio", "Helps recognize personal data."),
    ("osv", "Local OSV reference data", "Supports dependency checks."),
)


SCAN_STAGE = "File scan"
# The steps each file goes through in the file scan, in order. Presidio runs inside the built-in rules (on documents),
# so its time is subtracted from theirs.
SCAN_COMPONENTS = (
    ("extraction", "Content extraction", "Reads files and opens archives, documents and databases."),
    ("builtin", "Built-in rules and custom patterns", "Identifiers, exposure, insecure settings and your patterns."),
    ("presidio", "Microsoft Presidio", "Recognizes person names in documents."),
    ("detect-secrets", "Detect-secrets", "Credential keywords and high-entropy strings in code and configuration."),
    ("gitleaks", "Gitleaks", "Credential patterns, in batches of files."),
    ("osv", "Local OSV reference data", "Dependency manifests checked against vulnerability advisories."),
)


def scan_components(job: dict) -> list[StageComponent]:
    busy = dict(job.get("scan_busy") or {})
    checked = job.get("scan_checked") or {}
    if "presidio" in busy and "builtin" in busy:
        busy["builtin"] = max(0.0, busy["builtin"] - busy["presidio"])
    total = sum(busy.get(key, 0.0) for key, _, _ in SCAN_COMPONENTS) or 0.0
    return [StageComponent(name=name, description=description, checked=int(checked.get(key, 0)),
                           busy_seconds=round(busy.get(key, 0.0), 3),
                           share=round(busy.get(key, 0.0) / total, 4) if total else 0.0)
            for key, name, description in SCAN_COMPONENTS if checked.get(key) or busy.get(key)]


def seconds_since(stamp: str | None) -> float | None:
    if not stamp:
        return None
    return max(0, (datetime.now(timezone.utc) - datetime.fromisoformat(stamp)).total_seconds())


def scope_counts(job: dict) -> tuple[int | None, int | None]:
    files, folders = job.get("total_files"), job.get("total_folders")
    if files is not None and folders is not None:
        return files, folders

    # Older scans recorded entry types in coverage rather than inventory totals.
    coverage = job["coverage"]
    if job.get("integrity") is None or len(coverage) != job["total_items"]:
        return None, None
    files = folders = 0
    for row in coverage:
        if row["kind"] == "Directory":
            folders += 1
        elif row["status"] == "skipped" and set(row["reasons"]) & {"Symbolic link not followed", "Special file not opened"}:
            continue
        elif row["kind"] is None:
            return None, None
        else:
            files += 1
    return files, folders


def completed_rule_steps(job: dict) -> list[str]:
    integrity = job.get("integrity")
    if integrity is None:
        return ["Input inventory"] if "inventory" in job.get("durations", {}) else []

    steps = ["Input inventory", "File extraction", "Rules-based scan"]
    if integrity.get("verified") or "integrity" in job.get("scan_windows", {}):
        steps.append("Source integrity check")
    return steps


def recorded_timing(window: list[float] | None) -> dict:
    if not window:
        return {}
    started, ended = window
    return {
        "started": datetime.fromtimestamp(started, timezone.utc).isoformat(timespec="milliseconds"),
        "duration_seconds": round(ended - started, 6),
        "timing_basis": "measured",
    }


def legacy_rule_timing(job: dict, stage: str) -> dict:
    durations = job.get("durations", {})
    if stage == "inventory" and "inventory" in durations:
        return {"started": job.get("started"), "duration_seconds": durations["inventory"], "timing_basis": "inventory"}
    combined = durations.get("extraction and scanning")
    if stage in {"extraction", "rules"} and combined is not None:
        ended = job.get("scan_ended")
        started = (datetime.fromisoformat(ended) - timedelta(seconds=combined)).isoformat(timespec="seconds") if ended else None
        return {"started": started, "duration_seconds": combined, "timing_basis": "combined"}
    return {}


def rule_tool_details(job: dict, windows: dict) -> list[RuleToolDetail]:
    used = set(windows)
    if not windows:
        by_rule = {"gitleaks": "gitleaks", "detect-secrets": "detect-secrets", "osv-dependency": "osv"}
        for finding in job.get("findings", []):
            if finding.get("source_type") == "model":
                continue
            rule = finding["rule"]
            used.add("presidio" if rule.startswith("presidio-") else by_rule.get(rule, "builtin"))
            if len(used) == len(RULE_TOOLS):
                break
    return [
        RuleToolDetail(name=name, description=description, **recorded_timing(windows.get(key)))
        for key, name, description in RULE_TOOLS if key in used
    ]


def completed_rule_details(job: dict, steps: list[str]) -> list[CompletedRuleStep]:
    windows = job.get("scan_windows", {})
    details = []
    for name in steps:
        key = RULE_STAGES[name]
        timing = recorded_timing(windows.get(key))
        if not timing and not windows:
            timing = legacy_rule_timing(job, key)
        tools = rule_tool_details(job, windows) if key == "rules" else []
        details.append(CompletedRuleStep(name=name, tools=tools, **timing))
    return details


def pipeline_stages(job: dict) -> list[StageProgress]:
    """Every stage of an active audit in order, each waiting, running or done, so finished stages stay visible."""
    phases = set(job["phases"])
    stages = []
    if "inventory" in phases:
        stages.append(StageProgress(name="Inventory", completed=0, total=None, unit="files", eta_seconds=None))
    scanning = bool(phases & {"scanning", "extraction"})
    scanned = bool(job.get("scan_ended"))
    items, total_items = job.get("processed_items", 0), job.get("total_items") or 0
    data, total_data = job.get("processed_bytes", 0), job.get("total_bytes") or 0
    post_step = job.get("post_step")
    if scanned and not post_step:
        status, note = "done", None
    elif scanned:
        status, note = "running", post_step
    elif scanning and total_items and items >= total_items:
        status, note = "running", "Checking that the input did not change while it was read"
    elif scanning:
        status, note = "running", None
    else:
        status, note = "waiting", "Waiting for the inventory"
    finished = scanned or (total_items and items >= total_items)
    # Progress by data read: the last few inputs are often the largest, so a count of inputs runs ahead.
    stages.append(StageProgress(
        name=SCAN_STAGE, completed=total_data if finished else min(data, total_data), total=total_data or None,
        unit="bytes", eta_seconds=None if finished else job.get("eta_seconds"), components=scan_components(job),
        status=status, note=note, active=[] if scanned else job.get("active_items") or [],
        secondary=f"{(total_items if scanned else items):,} / {total_items:,} inputs" if total_items else None))
    if "deep database" in phases:
        stages.append(StageProgress(name="Deep database restore", completed=0, total=None, unit="databases", eta_seconds=None))
    if job.get("model_review_requested"):
        done, tasks = job.get("review_tasks_done", 0), job.get("review_tasks_total")
        summary = job.get("review_summary") or ""
        primary = next((value for name, value in (job.get("models") or {}).items()
                        if name == "Primary" and str(value).startswith("Unavailable")), "")
        unavailable = summary.startswith("AI review unavailable") or bool(primary)
        correlating, reporting = "correlation" in phases, "report" in phases
        if unavailable:
            reason = summary.removeprefix("AI review unavailable: ") if summary else str(primary).split("·", 1)[-1]
            status, note = "unavailable", reason.strip().rstrip(".")[:1].upper() + reason.strip().rstrip(".")[1:]
        elif tasks is not None and (correlating or reporting):
            status, note = ("done", None) if done >= tasks else ("incomplete", "Stopped before every group was reviewed")
        elif tasks is not None and "model review" in phases:
            status, note = "running", None
        elif scanned and "model review" in phases and not phases & {"scanning", "extraction"}:
            status, note = "running", "Checking the model servers and choosing findings to review"
        else:
            status, note = "waiting", "Waiting for the file scan"
        stages.append(StageProgress(name="AI review", completed=done if tasks is not None else 0, total=tasks or None,
                                    unit="groups", status=status, note=note,
                                    eta_seconds=rate_eta(done, tasks or 0, job.get("review_started")) if status == "running" else None))
        if not unavailable:
            if correlating:
                status, note = "running", None
            elif reporting and job.get("correlation_started"):
                status, note = "done", None
            elif reporting:
                status, note = "incomplete", "Did not run"
            else:
                status, note = "waiting", "Waiting for AI review"
            steps = job.get("correlation_progress") or {}
            done, total = (3, 3) if status == "done" else (steps.get("done", 0), 3)
            if status == "running" and steps.get("step"):
                waited = seconds_since(steps.get("since"))
                note = steps["step"] + (f" · {round(waited)} s" if waited and waited >= 5 else "")
            stages.append(StageProgress(name="Cross-file correlation", completed=done if status != "waiting" else 0,
                                        total=total, unit="steps", eta_seconds=None, status=status, note=note))
    report = job.get("report_progress") or {}
    reporting = "report" in phases
    stages.append(StageProgress(name="Report generation", completed=report.get("done", 0) if reporting else 0,
                                total=(report.get("total") or None) if reporting else None, unit="steps", eta_seconds=None,
                                status="running" if reporting else "waiting",
                                note=report.get("step") if reporting else "Waiting for the earlier stages"))
    return stages


def stage_progress(job: dict, pending_evidence: int) -> list[StageProgress]:
    phases = set(job["phases"])
    if not phases:
        return []
    if job.get("model_review_version") == 2 or not job.get("model_review_requested"):
        return pipeline_stages(job)
    # Audits from before review version 2: the stages their phases describe.
    stages = []
    if "inventory" in phases:
        stages.append(StageProgress(name="Inventory", completed=0, total=None, unit="files", eta_seconds=None))
    if phases & {"scanning", "extraction"}:
        stages.append(StageProgress(name=SCAN_STAGE, completed=job["processed_items"], total=job["total_items"] or None,
                                    unit="inputs", eta_seconds=job["eta_seconds"], components=scan_components(job)))
    if "deep database" in phases:
        stages.append(StageProgress(name="Deep database restore", completed=0, total=None, unit="databases", eta_seconds=None))
    batches = job["review_batches"]
    if "model review" in phases and "correlation" not in phases:
        stages.append(batch_progress("Primary model preliminary review", batches, "preliminary",
                                     stamp=job.get("review_started")))
    if "correlation" in phases:
        completed = sum(batch["status"] == "reviewed" for batch in batches if batch["phase"] == "correlation")
        if job.get("correlation_total_batches"):
            stages.append(batch_progress("Primary model correlation", batches, "correlation",
                                         total=job["correlation_total_batches"], stamp=job.get("correlation_started")))
        else:
            total = sum(item.get("source_type") != "model" for item in job["findings"])
            reviewed = max(0, total - pending_evidence)
            eta = rate_eta(reviewed, total, job.get("scan_ended")) if completed else None
            stages.append(StageProgress(name="Primary model correlation", completed=reviewed, total=total or None,
                                        unit="observations", eta_seconds=eta))
    screenings = [batch for batch in batches if batch["phase"] == "screening" and batch["status"] == "reviewing"]
    for batch in screenings:
        model = batch.get("model")
        if not model:
            continue
        elapsed = seconds_since(batch.get("submitted_at"))
        unit_time = job.get("helper_seconds_per_item", {}).get(model)
        eta = max(0, round(unit_time * len(batch["evidence_ids"]) - elapsed)) if unit_time and elapsed is not None else None
        stages.append(StageProgress(name=f"{model} screening", completed=0, total=len(batch["evidence_ids"]),
                                    unit="observations", eta_seconds=eta))
    if "report" in phases:
        stages.append(StageProgress(name="Report generation", completed=0, total=None, unit="reports", eta_seconds=None))
    return stages


def rate_eta(completed: int, total: int, stamp: str | None) -> int | None:
    elapsed = seconds_since(stamp)
    if elapsed is None or elapsed <= 0 or not 0 < completed < total:
        return None
    return round(elapsed * (total - completed) / completed)


def batch_progress(name, batches, phase, *, total=None, stamp=None):
    records = [batch for batch in batches if batch["phase"] == phase]
    completed = sum(batch["status"] == "reviewed" for batch in records)
    maximum = max(len(records), total or 0)
    return StageProgress(name=name, completed=completed, total=maximum or None, unit="batches",
                         eta_seconds=rate_eta(completed, maximum, stamp))


def model_activity(job: dict):
    from .schemas import ModelActivity

    if job.get("model_review_version") == 2:
        activity = []
        phases = job.get("phases", [])
        for name, row in (job.get("model_contributions") or {}).items():
            if phases:
                task = f"{row.get('status', 'ready')}. {row['tasks']:,} task(s) done."
            else:
                task = (f"{row['tasks']:,} task(s): {row['removed_as_placeholder']:,} removed as placeholders, "
                        f"{row['confirmed_real']:,} confirmed real, {row['needs_you']:,} need you, "
                        f"{row['escalations']:,} escalated")
                if row.get("agreement_rate") is not None:
                    task += f", {row['agreement_rate']:.0%} agreement with the primary model"
                if row.get("correlation_passes"):
                    task += f", {row['correlation_passes']} correlation pass"
                task += "."
            activity.append(ModelActivity(model=name, task=task, observations=row["tasks"],
                                          average_seconds_per_observation=row.get("average_seconds"),
                                          effective_seconds_per_observation=row.get("effective_seconds"),
                                          lanes=row.get("lanes")))
        if not activity:
            for name, status in job.get("models", {}).items():
                activity.append(ModelActivity(model=name, task=status, observations=0, average_seconds_per_observation=None))
        return activity
    roles = {"Primary": "general review and correlation", "Helper 1": "identifier and exposure screening",
             "Helper 2": "card and web-directory screening"}
    batches = job.get("review_batches", [])
    phases = job.get("phases", [])
    activity = []
    for name, duty in roles.items():
        status = job.get("models", {}).get(name)
        if not status:
            continue
        model_id = status.split(" · ", 1)[0]
        owned = [batch for batch in batches if batch.get("endpoint") == name
                 or (not batch.get("endpoint") and batch.get("model") == model_id)]
        live = [batch for batch in owned if batch["status"] == "reviewing"]
        measured = [batch for batch in owned if batch["status"] == "reviewed" and batch.get("elapsed_seconds") is not None]
        count = sum(len(batch["evidence_ids"]) for batch in measured)
        total = sum(batch["elapsed_seconds"] for batch in measured)
        if live:
            workload = sum(len(batch["evidence_ids"]) for batch in live)
            if name == "Primary":
                task = "Cross-checking findings across files" if "correlation" in phases else "Reviewing sensitive findings"
            else:
                names = {batch.get("task") for batch in live}
                task = ("Prioritizing identifier findings" if name == "Helper 1" else "Checking card findings") if names == {"finding triage"} else "Checking potential exposures"
            batches_label = "batch" if len(live) == 1 else "batches"
            task += f" for {workload:,} observations in {len(live)} active {batches_label}."
        elif not phases:
            task = "Work ended." if owned else "No work was assigned."
        elif "checking" in status.lower():
            task = "Checking endpoint and screening capability."
        elif any(marker in status.lower() for marker in ("disabled", "unavailable", "failed")):
            task = status + "."
        elif name != "Primary":
            # Older running coordinators had exposure-only routing.
            if "ready for exposure screening" in status:
                task = "Idle. This model is configured for exposure checks in this run."
            else:
                task = f"Idle. Waiting for eligible {duty} observations."
        else:
            task = "Waiting for the next review batch."
        activity.append(ModelActivity(model=name, task=task, observations=count,
                                      average_seconds_per_observation=round(total / count, 4) if count else None))
    return activity
