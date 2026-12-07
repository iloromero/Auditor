"""Run audits on a test corpus and score them against its ground truth.

    .venv/bin/python scripts/evaluate.py            # rules-only audit, then full audit with models
    .venv/bin/python scripts/evaluate.py --rules-only
    .venv/bin/python scripts/evaluate.py --score-only JOB_ID [--rules-job JOB_ID]
    .venv/bin/python scripts/evaluate.py --corpus tests/fixtures/corpus --ground-truth tests/ground_truth/example.yaml

Defaults: the configured test corpus (AUDITOR_TEST_CORPUS or .private/test-corpus.txt) and .private/ground-truth.yaml.
A ground truth describes one corpus, so keep real ones out of the repository; tests/ground_truth/example.yaml shows the
format on the synthetic fixtures.

Prints a table and saves work/evaluation-v2.json. Values in the ground truth are compared through the installation's
HMAC value references; no raw values are stored.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import yaml

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from auditor.config import CORPUS, PRIVATE, installation_paths  # noqa: E402
from auditor.detect import opaque  # noqa: E402
from auditor.jobs import load_job  # noqa: E402

GROUND_TRUTH = PRIVATE / "ground-truth.yaml"
VISIBLE = {"real", "review"}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
RULE_ALIASES = {"presidio-person": {"person-name", "presidio-person", "pii-record"}}


def glob_regex(pattern: str) -> re.Pattern:
    def braces(text):
        match = re.search(r"\{([^{}]*)\}", text)
        if not match:
            return [text]
        return [variant for option in match[1].split(",") for variant in braces(text[:match.start()] + option + text[match.end():])]

    alternatives = []
    for variant in braces(pattern):
        out, index = "", 0
        while index < len(variant):
            if variant.startswith("**/", index):
                out += r"(?:.*/)?"
                index += 3
            elif variant.startswith("**", index):
                out += r".*"
                index += 2
            elif variant[index] == "*":
                out += r"[^/]*"
                index += 1
            elif variant[index] == "?":
                out += r"[^/]"
                index += 1
            else:
                out += re.escape(variant[index])
                index += 1
        alternatives.append(out)
    return re.compile(r"^(?:" + "|".join(alternatives) + r")$")


def path_matches(entry: dict, path: str) -> bool:
    if "path" in entry:
        return path == entry["path"]
    if "paths" in entry:
        return path in entry["paths"]
    if "path_glob" in entry:
        return bool(glob_regex(entry["path_glob"]).match(path))
    return True


def run_audit(corpus: Path, offline: bool) -> tuple[str, float]:
    command = [str(BASE / ".venv/bin/auditor"), "scan", "--root", str(corpus)]
    if offline:
        command.append("--offline")
    started = time.monotonic()
    result = subprocess.run(command, capture_output=True, text=True, check=False, cwd=BASE)
    elapsed = time.monotonic() - started
    match = re.search(r"Audit ID ([0-9a-f]{24})", result.stdout)
    if not match:
        raise SystemExit(f"Audit did not start: {result.stdout[-500:]} {result.stderr[-500:]}")
    return match[1], elapsed


def score(job: dict, truth: dict, key: bytes) -> dict:
    findings = job["findings"]
    visible = [item for item in findings if item.get("verdict") in VISIBLE]
    coverage = {row["path"]: row for row in job["coverage"]}
    rows = []

    def find(entry, pool):
        found = []
        for item in pool:
            if not path_matches(entry, item["path"]):
                continue
            if entry.get("category") and item["category"] != entry["category"]:
                continue
            if entry.get("rule") and item["rule"] not in RULE_ALIASES.get(entry["rule"], {entry["rule"]}):
                continue
            if entry.get("line") and not (entry["line"] in item.get("lines", []) or item.get("line") == entry["line"]
                                          or any(abs(line - entry["line"]) <= 1 for line in item.get("lines", []))):
                continue
            found.append(item)
        return found

    for entry in truth["must_find"]:
        hits = [item for item in find(entry, visible) if item.get("verdict") == "real" or entry.get("needs_review_allowed")]
        severity_ok = any(SEVERITY_RANK[item["severity"]] >= SEVERITY_RANK[entry.get("min_severity", "low")] for item in hits)
        detail = f"{len(hits)} visible group(s)"
        if entry.get("rule") == "osv-dependency":
            detail += f"; {sum(item['counts'].get('occurrences', 0) for item in hits)} advisories"
        rows.append({"check": "must_find", "id": entry["id"], "passed": bool(hits) and severity_ok, "detail": detail,
                     "verdict": sorted({item["verdict"] for item in hits}), "severity": sorted({item["severity"] for item in hits})})
    acceptable = truth.get("acceptable_low", [])
    for entry in acceptable:
        hits = find(entry, visible)
        too_high = [item for item in hits if SEVERITY_RANK[item["severity"]] >= 2]
        rows.append({"check": "acceptable_low", "id": entry["id"], "passed": not too_high,
                     "detail": f"{len(hits)} visible group(s); none critical or high" if not too_high else f"{len(too_high)} high or critical"})
    for entry in truth["must_inspect"]:
        row = coverage.get(entry["path"])
        status = row["status"] if row else "missing"
        rows.append({"check": "must_inspect", "id": entry["path"], "passed": status == "inspected",
                     "detail": status + (f" ({'; '.join(row['reasons'])})" if row and row["reasons"] else "")})
    for index, entry in enumerate(truth["must_not_flag"]):
        label = entry.get("path") or entry.get("path_glob") or entry.get("pattern") or f"entry {index}"
        if "pattern" in entry:
            rows.append({"check": "must_not_flag", "id": label[:70], "passed": None,
                         "detail": "Code-only references are covered by tests/test_regression.py"})
            continue
        pool = find(entry, visible)
        exempt = [a for a in acceptable if any(path_matches(a, item["path"]) and a.get("category") == item["category"] for item in pool)]
        pool = [item for item in pool if not any(path_matches(a, item["path"]) and a.get("category") == item["category"] for a in exempt)]
        values = entry.get("values") or ([entry["value"]] if "value" in entry else [])
        if values:
            references = {opaque(key, "value", value.strip().casefold()) for value in values}
            pool = [item for item in pool if references & set(item.get("value_refs") or [])]
        rows.append({"check": "must_not_flag", "id": label[:70], "passed": not pool,
                     "detail": "not visible" if not pool else "; ".join(f"{i['rule']} {i['verdict']} {i['path']}" for i in pool[:3])})
    others = [item for item in visible if item["rule"] != "osv-dependency"]
    limit = truth["targets"]["visible_grouped_findings_max"]
    rows.append({"check": "target", "id": "visible grouped findings (excluding OSV)", "passed": len(others) <= limit,
                 "detail": f"{len(others)} ≤ {limit}; OSV groups {len(visible) - len(others)} counted separately"})
    return {"rows": rows, "visible": len(visible), "visible_excluding_osv": len(others),
            "verdicts": dict(Counter(item.get("verdict") for item in findings)),
            "visible_by_category": dict(Counter(item["category"] for item in visible)),
            "visible_by_rule": dict(Counter(item["rule"] for item in visible))}


def table(rows: list[dict]) -> str:
    lines = [f"{'Check':<15} {'Item':<62} {'Result':<6} Detail", "-" * 120]
    for row in rows:
        result = "n/a" if row["passed"] is None else "PASS" if row["passed"] else "FAIL"
        lines.append(f"{row['check']:<15} {row['id'][:62]:<62} {result:<6} {row['detail'][:80]}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--score-only")
    parser.add_argument("--rules-job")
    parser.add_argument("--rules-only", action="store_true")
    parser.add_argument("--corpus", type=Path, default=CORPUS, help="Corpus to audit (default: the configured test corpus)")
    parser.add_argument("--ground-truth", type=Path, default=GROUND_TRUTH)
    args = parser.parse_args()
    if not args.ground_truth.is_file():
        raise SystemExit(f"Ground truth not found: {args.ground_truth}")
    if not args.score_only and not (args.corpus and args.corpus.is_dir()):
        raise SystemExit("No test corpus: set AUDITOR_TEST_CORPUS or .private/test-corpus.txt, or pass --corpus")
    truth = yaml.safe_load(args.ground_truth.read_text())
    truth.setdefault("must_inspect", [])
    truth.setdefault("must_not_flag", [])
    paths = installation_paths()
    key = paths.evidence_key(create=False)
    timings = {}
    if args.score_only:
        full_id, rules_id = args.score_only, args.rules_job
    else:
        rules_id, timings["rules_only_wall_seconds"] = run_audit(args.corpus.resolve(), True)
        full_id = None
        if not args.rules_only:
            full_id, timings["full_audit_wall_seconds"] = run_audit(args.corpus.resolve(), False)
    output = {"ground_truth": args.ground_truth.name, "timings": timings}
    targets = truth["targets"]
    passed = True
    for label, job_id in (("rules_only", rules_id), ("full_with_models", full_id)):
        if not job_id:
            continue
        job = load_job(paths, job_id)
        result = score(job, truth, key)
        result.update({"audit_id": job_id, "status": job["status"], "scan_seconds": round(job.get("elapsed_seconds", 0), 1),
                       "durations": {name: round(value, 2) for name, value in job.get("durations", {}).items()},
                       "review_summary": job.get("review_summary"), "model_contributions": job.get("model_contributions"),
                       "correlations": len(job.get("correlations", []))})
        wall = timings.get("rules_only_wall_seconds" if label == "rules_only" else "full_audit_wall_seconds")
        if label == "rules_only":
            limit = targets["rules_only_scan_seconds_max"]
            measured = wall or result["scan_seconds"]
            result["rows"].append({"check": "target", "id": "rules-only scan time", "passed": measured <= limit,
                                   "detail": f"{measured:.1f} s ≤ {limit} s"})
        else:
            limit = targets["full_audit_with_models_minutes_max"] * 60
            measured = wall or sum(result["durations"].values())
            result["rows"].append({"check": "target", "id": "full audit with models", "passed": measured <= limit,
                                   "detail": f"{measured / 60:.1f} min ≤ {limit / 60:.0f} min"})
        output[label] = result
        print(f"\n=== {label} · audit {job_id} · {job['status']} ===")
        print(table(result["rows"]))
        passed &= all(row["passed"] is not False for row in result["rows"])
    output["all_passed"] = passed
    target = BASE / "work" / "evaluation-v2.json"
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(output, stream, indent=1)
    print(f"\nAll checks passed: {passed}. Saved {target.relative_to(BASE)}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
