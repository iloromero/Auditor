"""Qualify each configured local model per task type on the labeled set.

A model is used for a task type only when, on that type, its precision on "Placeholder/Not sensitive" is at least
0.97 (it does not hide real issues) and its recall on "Real" is at least 0.95. Results are measured on this
installation's own model servers, so speed and accuracy reflect its hardware. Raw requests and responses are not
stored. Run from Settings → Model qualification or ``scripts/qualify_models.py``.
"""

from __future__ import annotations

import json
import os
import random
import statistics
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

from .config import Paths
from .judge import TASK_TYPES, ask
from .model import HELPER2, PRIMARY, SLOTS, EndpointClient, ModelError, configured, effective_lanes, helper_endpoints

RUN_FILE = "qualification-run.json"
SET_FILE = "qualification-set.json"
RESULT_FILE = "qualification-v2.json"
STALE_SECONDS = 15 * 60  # a running qualification that has not reported for this long has stopped

PRECISION_MIN = 0.97
RECALL_MIN = 0.95
MIN_ITEMS = 8
SHORT_TYPES = {"credential", "email"}


def sample(items: list[dict], cap: int) -> list[dict]:
    rng = random.Random(7)
    bulk = [item for item in items if item["source"] == "corpus" and item["label"] == "hide" and item["task"]["type"] == "credential"]
    rest = [item for item in items if item not in bulk]
    rng.shuffle(bulk)
    chosen = rest + bulk[:cap]
    rng.shuffle(chosen)
    return chosen


def run_model(name: str, client: EndpointClient, items: list[dict], lanes: int, short: bool, progress=None) -> list[dict]:
    results = []

    def one(item):
        try:
            verdict, seconds = ask(client, item["task"], short=short)
            return {"id": item["task"]["id"], "type": item["task"]["type"], "label": item["label"], "valid": True,
                    "verdict": verdict.verdict, "confidence": verdict.confidence, "seconds": round(seconds, 3)}
        except ModelError as error:
            return {"id": item["task"]["id"], "type": item["task"]["type"], "label": item["label"], "valid": False,
                    "error": str(error)[:80], "seconds": None}

    with ThreadPoolExecutor(lanes) as pool:
        futures = [pool.submit(one, item) for item in items]
        for index, future in enumerate(as_completed(futures), 1):
            results.append(future.result())
            if progress is not None:
                progress(name)
    return results


def metrics(rows: list[dict]) -> dict:
    valid = [row for row in rows if row["valid"]]
    hidden = [row for row in valid if row["verdict"] in {"placeholder", "not_sensitive"}]
    real = [row for row in valid if row["label"] == "real"]
    latencies = [row["seconds"] for row in valid if row["seconds"] is not None]
    precision = (sum(row["label"] == "hide" for row in hidden) / len(hidden)) if hidden else None
    recall = (sum(row["verdict"] == "real" for row in real) / len(real)) if real else None
    hide_items = sum(row["label"] == "hide" for row in rows)
    real_items = sum(row["label"] == "real" for row in rows)
    enough = hide_items >= MIN_ITEMS and real_items >= MIN_ITEMS
    qualified = bool(enough and precision is not None and recall is not None and precision >= PRECISION_MIN and recall >= RECALL_MIN)
    return {
        "items": len(rows), "real_items": real_items, "placeholder_items": hide_items,
        "valid_json_rate": round(len(valid) / len(rows), 4) if rows else None,
        "precision_placeholder": round(precision, 4) if precision is not None else None,
        "recall_real": round(recall, 4) if recall is not None else None,
        "accuracy": round(sum((row["verdict"] == "real") == (row["label"] == "real") for row in valid) / len(valid), 4) if valid else None,
        "low_confidence_rate": round(sum(row.get("confidence") == "low" for row in valid) / len(valid), 4) if valid else None,
        "mean_seconds": round(statistics.mean(latencies), 3) if latencies else None,
        "p95_seconds": round(sorted(latencies)[int(len(latencies) * 0.95) - 1], 3) if len(latencies) >= 20 else None,
        "qualified": qualified,
        "reason": ("qualified" if qualified else "too few labeled items for this task type" if not enough else
                   f"needs precision ≥ {PRECISION_MIN} and recall ≥ {RECALL_MIN}"),
    }


def write_private(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(value, stream, indent=1)
    os.replace(temporary, path)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run(paths: Paths, items: list[dict], outputs: list[Path], *, models: list[str] | None = None, cap: int = 170,
        only: set[str] | None = None, status: Path | None = None) -> dict:
    """Qualify the primary model and enabled helpers on items and write the report to every path in outputs."""
    only = only or set()
    chosen = sample(items, cap)
    primary, primary_lanes, _, configuration = configured(paths)
    # The same lanes an audit would use: settings now, the server's advertised limit once it is reached.
    plan = {PRIMARY: (primary, primary_lanes, False, TASK_TYPES)}
    for helper in helper_endpoints(configuration):
        if configuration[SLOTS[helper.name]].get("enabled") is not True:
            continue
        short = helper.name == HELPER2
        plan[helper.name] = (helper, configuration.get(SLOTS[helper.name], {}).get("lanes", 1), short,
                             tuple(sorted(SHORT_TYPES)) if short else TASK_TYPES)
    wanted = [name for name in (models or list(plan)) if name in plan]
    subsets = {name: [item for item in chosen if item["task"]["type"] in plan[name][3] and (not only or item["task"]["type"] in only)]
               for name in wanted}
    started = time.monotonic()
    previous = {}
    for path in outputs:
        try:
            previous = json.loads(path.read_text())
            break
        except (OSError, ValueError):
            continue
    report = {"generated": now(), "set_size": len(items), "items_used": len(chosen),
              "thresholds": {"precision_placeholder": PRECISION_MIN, "recall_real": RECALL_MIN, "min_items_per_class": MIN_ITEMS},
              "set_composition": dict(Counter(f"{i['source']}/{i['task']['type']}/{i['label']}" for i in chosen)),
              "corpus_items": sum(item["source"] == "corpus" for item in chosen),
              # Keep earlier results only for configured slots this run does not re-test (or re-tests in part).
              "models": {name: entry for name, entry in (previous.get("models") or {}).items()
                         if name in plan and (only or name not in wanted)}}
    lock = threading.Lock()
    state = {"status": "running", "started": now(), "updated": now(), "done": 0,
             "total": sum(len(subset) for subset in subsets.values()), "models": wanted, "message": "Checking the model servers"}
    last = [0.0]

    def report_progress(name: str | None = None, *, force: bool = False) -> None:
        if status is None:
            return
        with lock:
            if name is not None:
                state["done"] += 1
                state["message"] = f"Testing {name}"
            if force or time.monotonic() - last[0] >= 1:
                last[0] = time.monotonic()
                state["updated"] = now()
                write_private(status, state)

    report_progress(force=True)

    def qualify(name):
        endpoint, requested, short, types = plan[name]
        client = EndpointClient(endpoint, deadline=120)
        advertised = None
        try:
            client.check_model(allow_cold_ollama=True)
            try:
                advertised = client.server_capacity()
            except (ModelError, AttributeError):
                advertised = None
            lanes, why = effective_lanes(configuration.get(SLOTS[name], {}), requested, advertised)
            began = time.monotonic()
            rows = run_model(name, client, subsets[name], lanes, short, report_progress)
            wall = time.monotonic() - began
        except ModelError as error:
            return name, {"model": endpoint.model, "endpoint": endpoint.origin, "error": str(error), "task_types": {}}
        finally:
            client.close()
        by_type = defaultdict(list)
        for row in rows:
            by_type[row["type"]].append(row)
        # Requests run on several lanes at once: scale request time by wall time over summed request time, so
        # the time per item reflects the endpoint's real throughput.
        request_total = sum(row["seconds"] for row in rows if row.get("seconds"))
        scale = wall / request_total if request_total else None
        task_types = {}
        for kind in types:
            if by_type[kind]:
                result = metrics(by_type[kind])
                if scale is not None and result.get("mean_seconds") is not None:
                    result["effective_seconds"] = round(result["mean_seconds"] * scale, 3)
                task_types[kind] = result
        return name, {"model": endpoint.model, "endpoint": endpoint.origin, "lanes_used": lanes, "lanes_reason": why,
                      "advertised_lanes": advertised, "requested_lanes": requested,
                      "prompt": "short" if short else "full", "overall": metrics(rows),
                      "wall_seconds": round(wall, 1), "effective_seconds_per_item": round(wall / len(rows), 3) if rows else None,
                      "task_types": task_types,
                      "misses": [row["id"] for row in rows if row["valid"] and row["label"] == "real" and row["verdict"] != "real"][:40],
                      "false_hides": [row["id"] for row in rows if row["valid"] and row["label"] == "real" and row["verdict"] in {"placeholder", "not_sensitive"}][:40]}

    with ThreadPoolExecutor(max(1, len(wanted))) as pool:
        for name, result in pool.map(qualify, wanted):
            if only and name in report["models"] and "task_types" in result:
                merged = dict(report["models"][name].get("task_types", {}))
                merged.update(result["task_types"])
                result["task_types"] = merged
                result["overall"] = report["models"][name].get("overall", result.get("overall"))
            report["models"][name] = result
    report["elapsed_seconds"] = round(time.monotonic() - started, 1)
    for target in outputs:
        write_private(target, report)
    if status is not None:
        state.update(status="done", done=state["total"], message="Finished", ended=now(), updated=now())
        write_private(status, state)
    return report


def run_status(paths: Paths) -> dict | None:
    """The latest dashboard-started run, with a run that stopped reporting marked as failed."""
    try:
        state = json.loads((paths.state / RUN_FILE).read_text())
    except (OSError, ValueError):
        return None
    if state.get("status") == "running":
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(state["updated"])).total_seconds()
        except (KeyError, ValueError, TypeError):
            age = STALE_SECONDS + 1
        if age > STALE_SECONDS:
            state.update(status="failed", message="Stopped unexpectedly")
    return state


def run_in_background(paths: Paths) -> int:
    """Entry point of the background unit: reuse the saved labeled set or build the synthetic one, then qualify."""
    from .jobs import Busy, locked
    from .qualification_set import build

    status = paths.state / RUN_FILE
    set_path = paths.state / SET_FILE
    try:
        with locked(paths):
            return qualify_saved(paths, status, set_path, build)
    except Busy:
        write_private(status, {"status": "failed", "started": now(), "updated": now(), "ended": now(), "done": 0,
                               "total": 0, "models": [], "message": "An audit was running; try again when it ends"})
        return 1


def qualify_saved(paths: Paths, status: Path, set_path: Path, build) -> int:
    try:
        if set_path.is_file():
            items = json.loads(set_path.read_text())
        else:
            write_private(status, {"status": "running", "started": now(), "updated": now(), "done": 0, "total": 0,
                                   "models": [], "message": "Building the labeled test set"})
            items = build(set_path)
        run(paths, items, [paths.state / RESULT_FILE], status=status)
        return 0
    except (OSError, ValueError, ModelError) as error:
        message = str(error) if isinstance(error, ModelError) else "Qualification could not run"
        write_private(status, {"status": "failed", "started": now(), "updated": now(), "ended": now(), "done": 0,
                               "total": 0, "models": [], "message": message[:200]})
        return 1
