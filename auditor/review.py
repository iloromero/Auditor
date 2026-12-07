"""v2 model review: up to three local model servers share one work queue.

- Helper 1 is the first-pass judge for the task types it qualified for.
- Helper 2 takes short credential and email tasks it qualified for.
- The primary model takes escalations (low confidence, disagreement), a sample of second opinions, every task type no
  helper qualified for, and the final cross-file correlation pass. The primary model's verdict stands.

Authority: models move Needs-review groups to Real, Placeholder or Not sensitive; they can lower a rule-Real group only
to Needs review and raise a rule-Placeholder group only to Needs review; they never change protected rules.
Raw values travel only in memory to the local servers; only IDs, timings, verdicts and sanitized reasons are kept.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import Counter
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .config import Paths, read_json
from .detect import SEVERITIES
from .judge import CONFIRMABLE, DEFINITIVE, PROTECTED, TASK_SHORT, TASK_TYPES, build_task, needs_context, sanitize_reason, task_type
from .model import HELPER1, HELPER2, PRIMARY, SLOTS, EndpointClient, ModelError, configured, effective_lanes, helper_endpoints
from .placeholder import NOT_SENSITIVE, PLACEHOLDER, REAL, REVIEW

HIDE = {PLACEHOLDER, NOT_SENSITIVE}
SECOND_OPINION_EVERY = 4


def stable_id(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()[:24]


def protected(group: dict) -> bool:
    return group["rule"] in PROTECTED or (group["rule"] in {"ssn", "payment-card"} and group.get("column")
                                          and group.get("rule_verdict") == REAL)


def qualification(paths: Paths | None = None) -> dict:
    """This installation's qualification results, kept in its own state folder (readable by the confined units).

    There is deliberately no fallback to another location: results describe one installation's models and hardware,
    so a copied folder or another machine's results must never enable models here.
    """
    if paths is None:
        return {}
    try:
        data = read_json(paths.state / "qualification-v2.json", None)
    except (OSError, ValueError):
        return {}
    return data or {}


def qualified_types(report: dict, name: str, model: str) -> set[str]:
    entry = report.get("models", {}).get(name) or {}
    if entry.get("model") != model:
        return set()
    return {kind for kind, values in (entry.get("task_types") or {}).items() if values.get("qualified")}


@dataclass
class Task:
    group_id: str
    kind: str          # decide | confirm | audit
    type: str          # credential | email | personal | security
    priority: tuple
    payload: dict
    values: list[str]
    first: dict | None = None
    attempts: set = field(default_factory=set)


class Link(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[str] = Field(min_length=2, max_length=12)
    note: str = Field(max_length=300)


class Links(BaseModel):
    model_config = ConfigDict(extra="forbid")
    links: list[Link] = Field(max_length=40)


CORRELATION_SYSTEM = (
    "You correlate confirmed findings from one defensive audit. Each finding has an id, rule, category, path, line "
    "and masked example. Group findings that describe the same underlying problem across files, such as disabled "
    "TLS verification in code and InsecureRequestWarning in committed output, the same credential reused in several "
    "files, or one internal server named in several configurations. Use only ids from the input. Return JSON "
    '{"links": [{"ids": ["..."], "note": "one sentence"}]} and an empty list when nothing is related.'
)


class Server:
    def __init__(self, name: str, client: EndpointClient, lanes: int, types: set[str], short: bool):
        self.name, self.client, self.lanes, self.types, self.short = name, client, lanes, types, short
        self.executor = ThreadPoolExecutor(max_workers=lanes, thread_name_prefix=f"auditor-{SLOTS.get(name, 'model')}")
        self.busy = 0
        self.available = False
        self.status = "checking"
        self.stats = Counter()
        self.seconds = 0.0  # summed request time across lanes
        self.latencies: list[float] = []
        self.lock = threading.Lock()
        self.lane_reason = ""
        # Wall-clock time with at least one request in flight: with parallel lanes this, divided by the requests
        # answered, is the real time per observation (request time alone overstates it by up to the lane count).
        self.inflight = 0
        self.active_since = 0.0
        self.active_wall = 0.0
        self.requests = 0

    def active_seconds(self) -> float:
        with self.lock:
            return self.active_wall + (time.monotonic() - self.active_since if self.inflight else 0.0)

    def close(self):
        self.executor.shutdown(wait=False, cancel_futures=True)
        self.client.close()


class ReviewRunner:
    """Coordinator-owned model review. Only the coordinator thread changes job state."""

    def __init__(self, paths: Paths, job: dict, client_factory=EndpointClient, contexts: dict | None = None):
        self.paths = paths
        self.job = job
        self.contexts = contexts if contexts is not None else {}
        self.started = time.monotonic()
        self.canceled = threading.Event()
        self.servers: dict[str, Server] = {}
        self.pending: list = []
        self.preflight_done = False
        self.preflight_ok = False
        self.client = None
        self.checks: dict[str, Future] = {}
        self.report = qualification(paths)
        self.failures = 0
        self.notice = ""  # why review stopped or could not run; kept at the front of the summary
        self.job.setdefault("models", {})
        self.job["model_review_version"] = 2
        try:
            primary, lanes, _, configuration = configured(paths)
        except (ModelError, OSError, ValueError, TypeError, AttributeError) as error:
            reason = str(error) if isinstance(error, ModelError) else "invalid or unreadable model configuration"
            self.job["models"][PRIMARY] = f"Unavailable · {reason}"
            self.preflight_done = True
            return
        # Lanes from the settings now; a lower limit the server advertises is applied when it is checked.
        primary_lanes, why = effective_lanes(configuration.get("primary", {}), lanes)
        self.add_server(PRIMARY, client_factory, primary, primary_lanes, set(TASK_TYPES), False, 60.0, why)
        self.client = self.servers[PRIMARY].client
        assigned = {primary.serving_address}
        for helper in helper_endpoints(configuration):
            settings = configuration.get(SLOTS[helper.name], {})
            if not settings.get("enabled", True):
                self.job["models"][helper.name] = f"{helper.model} · disabled in settings"
                continue
            if helper.serving_address in assigned:
                self.job["models"][helper.name] = f"{helper.model} · disabled · endpoint already assigned"
                continue
            types = qualified_types(self.report, helper.name, helper.model)
            if not types:
                self.job["models"][helper.name] = f"{helper.model} · not qualified for any task type (see Settings)"
                continue
            if helper.name == HELPER2:
                types &= {"credential", "email"}
            lanes_, why = effective_lanes(settings, settings.get("lanes", 1))
            self.add_server(helper.name, client_factory, helper, lanes_, types, helper.name == HELPER2,
                            60.0 if helper.is_ollama else 45.0, why)
            assigned.add(helper.serving_address)

    def add_server(self, name, client_factory, endpoint, lanes, types, short, deadline, why=""):
        try:
            client = (EndpointClient(endpoint, deadline=deadline) if client_factory is EndpointClient
                      else client_factory(endpoint))
        except ModelError as error:
            self.job["models"][name] = f"{endpoint.model} · disabled · {error}"
            return
        server = Server(name, client, lanes, types, short)
        server.lane_reason = why
        self.servers[name] = server
        self.job["models"][name] = f"{endpoint.model} · {endpoint.origin} · checking"
        self.checks[name] = server.executor.submit(self.check, server)

    @staticmethod
    def check(server: Server):
        server.client.check_model(allow_cold_ollama=True)
        # Ask the server how many requests it takes at once, and never send more than that.
        try:
            advertised = server.client.server_capacity()
        except (ModelError, AttributeError):
            advertised = None
        if advertised and advertised < server.lanes:
            server.lanes, server.lane_reason = advertised, "the server's advertised limit"
        return True

    # -- compatibility with the scan loop --------------------------------------------------------------
    def poll_preflight(self) -> None:
        for name, future in list(self.checks.items()):
            if not future.done():
                continue
            self.checks.pop(name)
            server = self.servers[name]
            endpoint = server.client.endpoint
            try:
                future.result()
                server.available = True
                types = ", ".join(TASK_SHORT[kind] for kind in sorted(server.types))
                duty = "escalations, second opinions, correlation and " + types if name == PRIMARY else types
                server.status = (f"ready · {server.lanes} lane{'s' if server.lanes > 1 else ''}"
                                 f"{f' (set by {server.lane_reason})' if server.lane_reason else ''} · {duty}")
            except ModelError as error:
                server.status = f"unavailable · {error}"
            self.job["models"][name] = f"{endpoint.model} · {endpoint.origin} · {server.status}"
        if not self.checks and not self.preflight_done:
            self.preflight_done = True
            primary = self.servers.get(PRIMARY)
            self.preflight_ok = bool(primary and primary.available)

    def preliminary(self, findings: dict) -> None:
        self.poll_preflight()

    # -- task selection --------------------------------------------------------------------------------
    def tasks(self, findings: dict) -> list[Task]:
        selected = []
        for group in findings.values():
            if group.get("source_type") == "model" or protected(group) or group.get("verdict_source") == "operator":
                continue
            if group.get("model_review") and not group["model_review"].get("error"):
                continue
            rule_verdict = group.get("rule_verdict", group.get("verdict"))
            context = self.contexts.get(group["id"])
            if rule_verdict == REVIEW:
                kind = "decide"
            elif rule_verdict == REAL and group["rule"] in CONFIRMABLE:
                kind = "confirm"
            elif rule_verdict in HIDE and context and group["rule"] in CONFIRMABLE and not (
                    set(group.get("reasons") or {}) <= DEFINITIVE):
                kind = "audit"
            else:
                continue
            payload = build_task(group, context)
            if not payload["values"] and not payload["excerpt"] and kind != "decide":
                continue
            severity = SEVERITIES.index(group.get("base_severity", group["severity"]))
            ambiguity = {"decide": 0, "confirm": 1, "audit": 2}[kind]
            selected.append(Task(group["id"], kind, payload["type"], (ambiguity, severity, group["path"]), payload,
                                 payload["values"]))
        return sorted(selected, key=lambda task: task.priority)

    # -- dispatch --------------------------------------------------------------------------------------
    def submit(self, server: Server, task: Task, role: str):
        server.busy += 1
        task.attempts.add(server.name)
        from .judge import ask

        def run():
            started = time.monotonic()
            with server.lock:
                if not server.inflight:
                    server.active_since = started
                server.inflight += 1
            try:
                return ask(server.client, task.payload, short=server.short)
            finally:
                ended = time.monotonic()
                with server.lock:
                    server.seconds += ended - started
                    server.requests += 1
                    server.inflight -= 1
                    if not server.inflight:
                        server.active_wall += ended - server.active_since

        future = server.executor.submit(run)
        self.pending.append((future, server, task, role))

    def first_server(self, task: Task, queue_left: int) -> Server | None:
        candidates = [server for server in self.servers.values()
                      if server.available and server.name != PRIMARY and task.type in server.types
                      and server.busy < server.lanes and not server.client.endpoint.in_quiet_window()]
        candidates.sort(key=lambda server: (server.name != HELPER1, server.busy))
        if candidates:
            return candidates[0]
        primary = self.servers.get(PRIMARY)
        helpers_exist = any(server.available and task.type in server.types for server in self.servers.values() if server.name != PRIMARY)
        # The primary model takes tasks no helper qualified for, and helps with the queue when it has free lanes.
        if primary and primary.available and primary.busy < primary.lanes and (not helpers_exist or queue_left > 2 * primary.lanes):
            return primary
        return None

    def finish(self, findings: dict, update, canceled) -> bool:
        while not self.preflight_done:
            if canceled():
                self.canceled.set()
                return False
            self.poll_preflight()
            time.sleep(0.1)
        if not self.preflight_ok:
            primary = self.servers.get(PRIMARY)
            if primary and primary.client.endpoint.in_quiet_window():
                self.notice = ("AI review unavailable: the primary model is within its quiet hours. "
                               "Resume the review after they end.")
            else:
                self.notice = "AI review unavailable: the primary model did not pass its check."
            self.job["review_summary"] = self.notice
            return False
        queue = self.tasks(findings)
        self.job["review_tasks_total"] = len(queue)
        self.job["review_tasks_done"] = 0
        self.job["phases"] = ["model review"]
        escalations: list[Task] = []
        second: list[Task] = []
        results = 0
        last = 0.0
        quiet = False
        while queue or escalations or second or self.pending:
            if canceled():
                self.canceled.set()
                break
            primary_server = self.servers[PRIMARY]
            if primary_server.client.endpoint.in_quiet_window():
                # The primary model's quiet hours began: stop sending work and leave the review to be resumed later.
                quiet = True
                self.notice = ("AI review paused: the primary model's quiet hours began. "
                               "Resume the review after they end; reviewed findings are kept.")
                break
            for collection in (escalations, second):
                while collection and primary_server.busy < primary_server.lanes:
                    task = collection.pop(0)
                    self.submit(primary_server, task, "escalation" if collection is escalations else "second")
            index = 0
            while index < len(queue):
                server = self.first_server(queue[index], len(queue))
                if server is None:
                    index += 1
                    continue
                self.submit(server, queue.pop(index), "first")
            for item in [entry for entry in self.pending if entry[0].done()]:
                self.pending.remove(item)
                future, server, task, role = item
                server.busy -= 1
                try:
                    verdict, seconds = future.result()
                except (ModelError, OSError, ValueError) as error:
                    server.stats["invalid"] += 1
                    if role == "first" and PRIMARY not in task.attempts:
                        escalations.append(task)
                        server.stats["escalated"] += 1
                    elif role == "first" and primary_server.name not in task.attempts:
                        escalations.append(task)
                    else:
                        self.record(findings, task, None, server, role, error=str(error))
                        self.failures += 1
                        results += 1
                    continue
                server.stats["tasks"] += 1
                server.latencies.append(seconds)
                if role == "first":
                    task.first = {"server": server.name, "model": server.client.endpoint.model, "verdict": verdict.verdict,
                                  "confidence": verdict.confidence, "reason": sanitize_reason(verdict.reason, task.values)}
                    if server.name != PRIMARY and verdict.confidence == "low":
                        server.stats["escalated"] += 1
                        escalations.append(task)
                        continue
                    if server.name != PRIMARY and (server.stats["tasks"] % SECOND_OPINION_EVERY == 0
                                                   or (task.kind == "decide" and verdict.verdict == REAL)
                                                   or (task.kind in {"confirm"} and verdict.verdict in HIDE)
                                                   or (task.kind == "audit" and verdict.verdict == REAL)):
                        second.append(task)
                        continue
                    self.record(findings, task, verdict, server, role)
                    results += 1
                else:
                    self.record(findings, task, verdict, server, role)
                    results += 1
                self.job["review_tasks_done"] = results
            now = time.monotonic()
            if now - last > 0.5:
                self.contribution()
                update()
                last = now
            time.sleep(0.02)
        self.contribution()
        if self.canceled.is_set() or self.failures or quiet:
            return False
        self.correlate(findings, update)
        self.contribution()
        update()
        return True

    # -- applying verdicts -----------------------------------------------------------------------------
    def record(self, findings: dict, task: Task, verdict, server: Server, role: str, *, error: str | None = None) -> None:
        group = findings.get(task.group_id)
        if group is None:
            return
        review = {"kind": task.kind, "type": task.type, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        if task.first:
            review["first"] = task.first
        if verdict is None:
            review["error"] = (error or "no valid answer")[:120]
            group["model_review"] = review
            return
        final = {"server": server.name, "model": server.client.endpoint.model, "verdict": verdict.verdict,
                 "confidence": verdict.confidence, "reason": sanitize_reason(verdict.reason, task.values)}
        review["final"] = final
        if role in {"second", "escalation"} and task.first:
            agree = task.first["verdict"] == verdict.verdict or (task.first["verdict"] in HIDE and verdict.verdict in HIDE)
            review["agreement"] = agree
            review["escalated"] = role == "escalation"
            helper = self.servers.get(task.first["server"])
            if helper is not None and helper.name != PRIMARY:
                helper.stats["compared"] += 1
                helper.stats["agreed"] += agree
                if not agree:
                    helper.stats["disagreed"] += 1
        group["model_review"] = review
        self.apply(group, verdict.verdict, final, server)

    def apply(self, group: dict, verdict: str, final: dict, server: Server) -> None:
        before = group["verdict"]
        rule_verdict = group.get("rule_verdict", before)
        model_label = f"model:{final['model']}"
        if protected(group):
            return
        if rule_verdict == REVIEW:
            group["verdict"] = verdict
        elif rule_verdict == REAL:
            group["verdict"] = REVIEW if verdict in HIDE else REAL
        elif rule_verdict in HIDE:
            group["verdict"] = REVIEW if verdict == REAL else rule_verdict
        group["verdict_source"] = model_label
        group["verdict_reason"] = final["reason"] or group.get("verdict_reason", "")
        group["likely_test"] = group["verdict"] in HIDE
        if group["verdict"] in HIDE:
            group.setdefault("base_severity", group["severity"])
            group["severity"] = "low"
        elif before in HIDE:
            group["severity"] = group.get("base_severity", group["severity"])
        assessment = f"{final['model']} · {final['verdict'].replace('_', ' ')} · {final['reason']}"
        group.setdefault("assessments", [])
        if assessment not in group["assessments"]:
            group["assessments"].append(assessment[:300])
        if group.get("source_type", "rules") == "rules":
            group["source_type"] = "both"
        # Contribution accounting by the model whose verdict stands.
        if before in {REAL, REVIEW} and group["verdict"] in HIDE:
            server.stats["removed"] += 1
        elif group["verdict"] == REAL and before in {REAL, REVIEW}:
            server.stats["confirmed"] += 1
        elif group["verdict"] == REVIEW and before != REVIEW:
            server.stats["needs_you"] += 1
        elif group["verdict"] in HIDE and before in HIDE:
            server.stats["placeholders_confirmed"] += 1
        elif group["verdict"] == REVIEW:
            server.stats["needs_you"] += 1

    # -- correlation -----------------------------------------------------------------------------------
    def correlate(self, findings: dict, update) -> None:
        def step(done: int, label: str) -> None:
            # Three steps: link by rule, one primary-model request (most of the time, no partial progress), record.
            self.job["correlation_progress"] = {"done": done, "total": 3, "step": label,
                                                "since": datetime.now(timezone.utc).isoformat(timespec="seconds")}
            update(True)

        self.job["phases"] = ["correlation", "model review"]
        self.job["correlation_started"] = datetime.now(timezone.utc).isoformat()
        step(0, "Linking findings that share values or files")
        real = [group for group in findings.values() if group["verdict"] == REAL and group["rule"] != "osv-dependency"]
        links = deterministic_links(real)
        primary_server = self.servers.get(PRIMARY)
        if primary_server and primary_server.available and len(real) >= 2:
            step(1, f"Asking the primary model to link {min(len(real), 150):,} real findings (one request)")
            summary = [{"id": group["id"], "rule": group["rule"], "category": group["category"],
                        "path": group["path"] + (" / " + group["member"] if group.get("member") else ""),
                        "line": group.get("line"), "example": (group.get("examples") or [""])[0][:80]}
                       for group in sorted(real, key=lambda g: (g["rule"], g["path"]))[:150]]
            started = time.monotonic()
            try:
                content = primary_server.client.judge(
                    [{"role": "system", "content": CORRELATION_SYSTEM},
                     {"role": "user", "content": json.dumps({"findings": summary}, ensure_ascii=False)}],
                    Links.model_json_schema(), max_tokens=900)
                start, end = content.find("{"), content.rfind("}")
                result = Links.model_validate_json(content[start:end + 1])
                known = {item["id"] for item in summary}
                for link in result.links:
                    ids = sorted({identity for identity in link.ids if identity in known})
                    if len(ids) >= 2:
                        links.append({"ids": ids, "note": sanitize_reason(link.note, []), "source": primary_server.client.endpoint.model})
                primary_server.stats["correlation"] += 1
                self.job["correlation_status"] = "completed"
            except (ModelError, ValidationError, ValueError) as error:
                self.job["correlation_status"] = f"model correlation failed: {str(error)[:80]}"
            finally:
                primary_server.seconds += time.monotonic() - started
        step(2, "Recording the links")
        unique = []
        seen = set()
        for link in links:
            key = tuple(link["ids"])
            if key in seen:
                continue
            seen.add(key)
            unique.append(link)
            for identity in link["ids"]:
                group = findings.get(identity)
                if group is not None:
                    related = group.setdefault("related", [])
                    for other in link["ids"]:
                        if other != identity and other not in related:
                            related.append(other)
                    note = f"Correlation · {link['note']}"
                    group.setdefault("assessments", [])
                    if note not in group["assessments"]:
                        group["assessments"].append(note[:300])
        self.job["correlations"] = unique
        step(3, f"{len(unique):,} link(s) found")

    # -- reporting -------------------------------------------------------------------------------------
    def contribution(self) -> None:
        rows = {}
        for name, server in self.servers.items():
            stats = server.stats
            latencies = server.latencies
            rows[name] = {
                "model": server.client.endpoint.model, "endpoint": server.client.endpoint.origin,
                "status": server.status, "lanes": server.lanes, "task_types": sorted(server.types),
                "tasks": stats["tasks"], "removed_as_placeholder": stats["removed"],
                "placeholders_confirmed": stats["placeholders_confirmed"], "confirmed_real": stats["confirmed"],
                "needs_you": stats["needs_you"], "escalations": stats["escalated"], "invalid": stats["invalid"],
                "compared_with_primary": stats["compared"], "agreed_with_primary": stats["agreed"],
                "agreement_rate": round(stats["agreed"] / stats["compared"], 3) if stats["compared"] else None,
                "correlation_passes": stats["correlation"], "busy_seconds": round(server.seconds, 2),
                "average_seconds": round(sum(latencies) / len(latencies), 3) if latencies else None,
                "active_seconds": round(server.active_seconds(), 2),
                "effective_seconds": round(server.active_seconds() / server.requests, 3) if server.requests else None,
            }
        self.job["model_contributions"] = rows
        total = sum(row["tasks"] for row in rows.values())
        groups = len({identity for identity in self.job.get("reviewed_ids", [])})
        removed = sum(row["removed_as_placeholder"] for row in rows.values())
        kept_hidden = sum(row["placeholders_confirmed"] for row in rows.values())
        confirmed = sum(row["confirmed_real"] for row in rows.values())
        needs = sum(row["needs_you"] for row in rows.values())
        reviewed = self.job.get("review_tasks_done", 0)
        counts = (f"AI review: {reviewed:,} groups reviewed; {removed:,} removed as placeholders; "
                  f"{kept_hidden:,} rule placeholders confirmed; {confirmed:,} confirmed real; {needs:,} need you.")
        self.job["review_summary"] = f"{self.notice} {counts}" if self.notice and reviewed else self.notice or counts
        self.job["model_requests"] = total
        del groups

    def close(self) -> None:
        self.canceled.set()
        self.contribution()
        for server in self.servers.values():
            server.close()
        self.job["durations"]["model review"] = time.monotonic() - self.started


def deterministic_links(groups: list[dict]) -> list[dict]:
    """Links that need no model: shared value references across files, and TLS evidence in code and output."""
    links = []
    by_ref: dict[str, list[dict]] = {}
    for group in groups:
        for reference in group.get("value_refs", [])[:50]:
            by_ref.setdefault(reference, []).append(group)
    for reference, members in by_ref.items():
        files = {group["file_id"] for group in members}
        if len(files) >= 2 and any(group["category"] == "Secrets" for group in members):
            links.append({"ids": sorted({group["id"] for group in members})[:12],
                          "note": f"The same masked value appears in {len(files)} files.", "source": "rules"})
    tls = [group for group in groups if group["rule"] == "tls-verification-disabled"]
    warnings = [group for group in groups if group["rule"] == "insecure-request-warning"]
    for warning in warnings:
        project = warning["path"].split("/", 1)[0]
        code = [group for group in tls if group["path"].split("/", 1)[0] == project]
        if code:
            links.append({"ids": sorted({warning["id"], *(group["id"] for group in code)}),
                          "note": "Committed output shows unverified HTTPS requests, corroborating disabled TLS verification in the same project.",
                          "source": "rules"})
    return links
