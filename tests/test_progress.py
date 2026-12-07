from datetime import datetime, timedelta, timezone

from auditor.progress import completed_rule_details, completed_rule_steps, scope_counts, stage_progress
from auditor.scan_timing import merge_windows


def test_scope_counts_recover_older_inventory_without_counting_links_or_special_entries():
    job = {"integrity": {"verified": True}, "total_items": 5, "coverage": [
        {"kind": "Directory", "status": "inspected", "reasons": []},
        {"kind": "Text", "status": "inspected", "reasons": []},
        {"kind": "Filesystem", "status": "failed", "reasons": ["File unreadable or changed"]},
        {"kind": "Filesystem", "status": "skipped", "reasons": ["Symbolic link not followed"]},
        {"kind": "Filesystem", "status": "skipped", "reasons": ["Special file not opened"]},
    ]}
    assert scope_counts(job) == (2, 1)
    assert scope_counts({**job, "integrity": None}) == (None, None)
    assert scope_counts({**job, "total_items": 6}) == (None, None)
    assert scope_counts({**job, "total_files": 0, "total_folders": 0}) == (0, 0)


def test_completed_rule_steps_follow_saved_checkpoints():
    assert completed_rule_steps({"phases": ["inventory"]}) == []
    inventory_done = {"phases": ["extraction", "scanning"], "durations": {"inventory": 0}}
    assert completed_rule_steps(inventory_done) == ["Input inventory"]
    assert completed_rule_steps({**inventory_done, "scan_ended": "saved", "status": "Canceled"}) == ["Input inventory"]
    scan_done = {**inventory_done, "phases": ["correlation"], "integrity": {"verified": True}}
    assert completed_rule_steps(scan_done) == [
        "Input inventory", "File extraction", "Rules-based scan", "Source integrity check",
    ]


def test_completed_rule_details_keep_older_timings_distinct_from_measurements():
    job = {
        "started": "2026-12-04T12:00:00+00:00", "scan_ended": "2026-12-04T12:00:36+00:00",
        "durations": {"inventory": 1.5, "extraction and scanning": 34.5},
        "integrity": {"verified": True},
        "findings": [{"rule": rule} for rule in ("gitleaks", "detect-secrets", "presidio-person", "osv-dependency")],
    }
    inventory, extraction, scan, integrity = completed_rule_details(job, completed_rule_steps(job))
    assert (inventory.timing_basis, inventory.duration_seconds) == ("inventory", 1.5)
    assert extraction.timing_basis == scan.timing_basis == "combined"
    assert extraction.duration_seconds == scan.duration_seconds == 34.5
    assert (integrity.started, integrity.duration_seconds) == (None, None)
    assert [tool.name for tool in scan.tools] == ["Gitleaks", "Detect-secrets", "Microsoft Presidio", "Local OSV reference data"]
    assert all(tool.timing_basis == "unrecorded" for tool in scan.tools)

    windows = {"rules": [104, 107], "gitleaks": [104, 107]}
    merge_windows(windows, {"rules": [101, 105], "gitleaks": [105, 109]})
    job["scan_windows"] = windows
    measured_scan = completed_rule_details(job, ["Rules-based scan"])[0]
    assert (measured_scan.timing_basis, measured_scan.duration_seconds) == ("measured", 6)
    assert (measured_scan.tools[0].name, measured_scan.tools[0].duration_seconds) == ("Gitleaks", 5)


def test_active_stage_progress_counts_and_estimates():
    started = (datetime.now(timezone.utc) - timedelta(seconds=40)).isoformat()
    job = {  # an audit from before review version 2
        "phases": ["extraction", "scanning", "model review"], "model_review_requested": True,
        "processed_items": 10, "total_items": 20, "eta_seconds": 15,
        "review_started": started,
        "review_batches": [
            {"phase": "preliminary", "status": "reviewed"},
            {"phase": "preliminary", "status": "reviewing"},
        ],
        # Busy seconds summed across workers; Presidio runs inside the built-in rules and is subtracted from them.
        "scan_busy": {"extraction": 4.0, "builtin": 5.0, "presidio": 1.0, "gitleaks": 2.0, "rules": 8.0},
        "scan_checked": {"extraction": 12, "builtin": 12, "presidio": 3, "gitleaks": 9},
    }
    scan, review = stage_progress(job, 0)
    assert (scan.name, review.name) == ("File scan", "Primary model preliminary review")
    assert scan.completed == 10 and scan.total == 20 and scan.eta_seconds == 15
    parts = {item.name: item for item in scan.components}
    assert list(parts) == ["Content extraction", "Built-in rules and custom patterns", "Microsoft Presidio", "Gitleaks"]
    assert parts["Built-in rules and custom patterns"].busy_seconds == 4.0 and parts["Microsoft Presidio"].checked == 3
    assert abs(sum(item.share for item in scan.components) - 1) < 0.001 and parts["Content extraction"].share == 0.3636
    assert review.completed == 1 and review.total == 2 and review.eta_seconds == 40

    job.update(phases=["correlation"], correlation_started=started, correlation_total_batches=4)
    job["review_batches"] = [{"phase": "correlation", "status": "reviewed"}] * 2
    stage, = stage_progress(job, 0)
    assert (stage.name, stage.completed, stage.total, stage.eta_seconds) == ("Primary model correlation", 2, 4, 40)


def test_pipeline_keeps_finished_stages_and_shows_ai_review_only_when_requested():
    def names(stages):
        return [(stage.name, stage.status) for stage in stages]

    scanning = {"phases": ["extraction", "scanning"], "processed_items": 30, "total_items": 100, "eta_seconds": 20,
                "processed_bytes": 1000, "total_bytes": 8000, "scan_ended": None, "model_review_requested": False,
                "active_items": [{"path": "data/export.zip", "bytes": 5000, "files": 1, "seconds": 12}]}
    # Use local models off: no AI stages at all.
    assert names(stage_progress(scanning, 0)) == [("File scan", "running"), ("Report generation", "waiting")]
    # The file scan measures data read; the input count is secondary, and slow files are listed.
    scan = stage_progress(scanning, 0)[0]
    assert (scan.completed, scan.total, scan.unit, scan.secondary) == (1000, 8000, "bytes", "30 / 100 inputs")
    assert scan.active[0].path == "data/export.zip" and scan.active[0].seconds == 12
    # Every input counted but the worker still checking the input did not change: full bar, still running.
    tail = stage_progress({**scanning, "processed_items": 100, "processed_bytes": 7990}, 0)[0]
    assert (tail.status, tail.completed, tail.eta_seconds) == ("running", 8000, None) and "did not change" in tail.note
    # After the worker: the post-scan step is named.
    post = stage_progress({**scanning, "scan_ended": "2026-12-05T10:00:00+00:00", "post_step": "Applying your false-positive rules"}, 0)[0]
    assert (post.status, post.note, post.active) == ("running", "Applying your false-positive rules", [])
    # Use local models on: AI review is listed from the start and waits at zero for the file scan.
    job = {**scanning, "model_review_requested": True, "model_review_version": 2, "phases": ["extraction", "scanning", "model review"]}
    stages = stage_progress(job, 0)
    assert names(stages) == [("File scan", "running"), ("AI review", "waiting"), ("Cross-file correlation", "waiting"),
                             ("Report generation", "waiting")]
    assert stages[1].completed == 0 and stages[1].note == "Waiting for the file scan"
    # Model check before review: the AI stage is running and says what it is doing.
    job.update(phases=["model review"], scan_ended="2026-12-05T10:00:00+00:00", processed_items=99)
    assert stage_progress(job, 0)[1].status == "running" and "model servers" in stage_progress(job, 0)[1].note
    # Review running: the file scan stays, complete.
    job.update(review_tasks_total=10, review_tasks_done=4, review_started=datetime.now(timezone.utc).isoformat())
    scan, review, correlation, report = stage_progress(job, 0)
    assert (scan.status, scan.completed, scan.total, scan.eta_seconds, scan.secondary) == ("done", 8000, 8000, None, "100 / 100 inputs")
    assert (review.status, review.completed, review.total) == ("running", 4, 10)
    # Correlation: review done, correlation running.
    job.update(phases=["correlation", "model review"], review_tasks_done=10, correlation_started="2026-12-05T10:05:00+00:00",
               correlation_progress={"done": 1, "total": 3, "step": "Asking the primary model to link 12 real findings (one request)",
                                     "since": datetime.now(timezone.utc).isoformat()})
    assert names(stage_progress(job, 0))[1:3] == [("AI review", "done"), ("Cross-file correlation", "running")]
    correlation = stage_progress(job, 0)[2]
    assert (correlation.completed, correlation.total, correlation.unit) == (1, 3, "steps") and "primary model" in correlation.note
    job.update(phases=["report"], report_progress={"done": 7, "total": 21, "step": "Writing real issues by file"})
    report = stage_progress(job, 0)[3]
    assert (report.completed, report.total, report.note) == (7, 21, "Writing real issues by file")
    assert stage_progress(job, 0)[2].completed == 3
    assert names(stage_progress(job, 0))[1:] == [("AI review", "done"), ("Cross-file correlation", "done"),
                                                 ("Report generation", "running")]
    # No usable model: the AI stage says why, and correlation is not listed.
    down = {**scanning, "model_review_requested": True, "model_review_version": 2,
            "models": {"Primary": "Unavailable · No primary model is configured (Settings → Models)"}}
    stages = stage_progress(down, 0)
    assert names(stages) == [("File scan", "running"), ("AI review", "unavailable"), ("Report generation", "waiting")]
    assert stages[1].note == "No primary model is configured (Settings → Models)"
    # Finished audits show no progress stages.
    assert stage_progress({**job, "phases": []}, 0) == []
