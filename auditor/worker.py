"""Offline worker entry point. Stdout carries sanitized messages only."""

from __future__ import annotations

import argparse
import bisect
import errno
import fcntl
import io
import json
import multiprocessing
import mmap
import os
import resource
import signal
import socket
import subprocess
import struct
import stat
import sys
import time
import zlib
from collections import deque
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from .config import BASE, Limits, Paths, approved_root, descriptor_budget
from .detect import Observations, masked_path, opaque
from .extract import Bounded, Budget, Content, external, parse
from .git_history import pack_contents
from .inventory import Entry, inventory, inventory_totals, open_root, read_entry
from .reference import advisories, artifact, dependencies
from .scan_timing import ScanTiming, merge_windows
from .tool_settings import ToolSettings, allowlist as tool_allowlist
from sqlite3 import Error as SQLiteError

ROOT: int
SETTINGS: Limits
TOOLS = ToolSettings()
KEY: bytes
EXPANSION: object
REFERENCE: Path
READ_SLOTS: object
PLUGIN_CACHE = None
ANALYZER = None
ALLOWLIST: dict = {}
CUSTOM = None  # operator custom patterns (auditor.custom_rules.Matcher), set in main before any fork
INVENTORY: dict = {}
MAX_RULE_INPUT = 8 * 1024**2


class SharedExpansion:
    """An interprocess budget whose exclusive lock is released if a worker dies."""

    def __init__(self, capacity: int):
        self.fd = os.memfd_create("auditor-expansion", os.MFD_CLOEXEC)
        os.ftruncate(self.fd, 8)
        self.bytes = mmap.mmap(self.fd, 8)
        self.value = capacity

    @contextmanager
    def get_lock(self):
        fcntl.lockf(self.fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.lockf(self.fd, fcntl.LOCK_UN)

    @property
    def value(self) -> int:
        return struct.unpack_from("q", self.bytes)[0]

    @value.setter
    def value(self, value: int):
        struct.pack_into("q", self.bytes, 0, value)

    def close(self):
        self.bytes.close()
        os.close(self.fd)


class ReadSlots:
    """Bound concurrent reads without stranding a slot on worker termination."""

    def __init__(self, slots: int):
        self.fd = os.memfd_create("auditor-read-slots", os.MFD_CLOEXEC)
        self.slots = slots
        os.ftruncate(self.fd, slots)

    @contextmanager
    def reserve(self):
        slot = os.getpid() % self.slots
        while True:
            try:
                fcntl.lockf(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, slot)
                break
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EAGAIN):
                    raise
                slot = (slot + 1) % self.slots
                time.sleep(0.002)
        try:
            yield
        finally:
            fcntl.lockf(self.fd, fcntl.LOCK_UN, 1, slot)

    def close(self):
        os.close(self.fd)


def emit(message: dict) -> None:
    print(json.dumps(message, ensure_ascii=True, separators=(",", ":")), flush=True)


def coverage(entry: Entry, status: str, reasons: list[str], member: str | None = None,
             kind: str | None = None) -> dict:
    return {"id": opaque(KEY, "file", entry.name), "path": masked_path(entry.name), "member": member,
            "status": status, "reasons": sorted(set(reasons)), "size": entry.size, "kind": kind}


def worker_alarm(_signum, _frame):
    raise TimeoutError("Item deadline reached")


def initialize(root: int, limits: Limits, key: bytes, expansion, reference: Path, read_slots: ReadSlots,
               tool_settings: ToolSettings | None = None) -> None:
    global ROOT, SETTINGS, KEY, EXPANSION, REFERENCE, READ_SLOTS, TOOLS, PLUGIN_CACHE, ALLOWLIST
    ROOT, SETTINGS, KEY, EXPANSION, REFERENCE, READ_SLOTS = root, limits, key, expansion, reference, read_slots
    TOOLS = tool_settings or ToolSettings.from_limits(limits)
    ALLOWLIST = tool_allowlist(TOOLS)
    from . import placeholder

    placeholder.DISABLED = set(TOOLS.builtin_fp_disabled)
    PLUGIN_CACHE = None
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    memory = limits.worker_memory_mib * 1024**2
    # The hard limit leaves room for DuckDB's address-space reservations; the unit's MemoryMax bounds real memory.
    resource.setrlimit(resource.RLIMIT_AS, (memory, max(memory, 16 * 1024**3)))
    output = max(limits.file_bytes, 1024**2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (output, output))
    current, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    budget = descriptor_budget(limits.open_files, limits.workers)
    maximum = min(budget, hard) if hard >= 0 else budget
    resource.setrlimit(resource.RLIMIT_NOFILE, (maximum, maximum))
    signal.signal(signal.SIGALRM, worker_alarm)
    os.environ.update({"OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1",
                       "MKL_NUM_THREADS": "1", "HF_HUB_OFFLINE": "1"})


def git_object(entry: Entry, data: bytes) -> Content:
    decompressor = zlib.decompressobj()
    data = decompressor.decompress(data, SETTINGS.file_bytes + 1)
    if len(data) > SETTINGS.file_bytes or not decompressor.eof:
        raise Bounded("Git object size or compression limit reached")
    header, separator, body = data.partition(b"\0")
    if not separator or not header.startswith((b"blob ", b"commit ", b"tag ", b"tree ")):
        raise Bounded("Invalid Git object")
    if header.startswith(b"tree "):
        return Content("", "Git tree", reason="Git tree metadata indexed through file IDs; history path recovery unavailable")
    return Content("", "Git history", body.decode("utf-8", "replace"))


def detect_secret_rules(name: str, text: str, obs: Observations) -> None:
    """detect-secrets corroborates Auditor's literal checks; standalone hits must pass the v2 value engine."""
    global PLUGIN_CACHE
    if obs.role in {"generated", "data", "document", "prose"}:
        return
    if PLUGIN_CACHE is None:
        from detect_secrets.plugins.aws import AWSKeyDetector
        from detect_secrets.plugins.high_entropy_strings import Base64HighEntropyString
        from detect_secrets.plugins.keyword import KeywordDetector

        PLUGIN_CACHE = [AWSKeyDetector()]
        if TOOLS.detect_secrets_keyword:
            PLUGIN_CACHE.append(KeywordDetector())
        PLUGIN_CACHE.append(Base64HighEntropyString(limit=TOOLS.detect_secrets_entropy))
    for index, line in enumerate(text.splitlines(), 1):
        if len(line) > 4096 or not any(marker in line for marker in ("=", ":", "AKIA", "ASIA")):
            continue
        for plugin in PLUGIN_CACHE:
            for result in plugin.analyze_line(name, line, line_number=index):
                if result.secret_value:
                    obs.external_secret("detect-secrets 1.5.0", type(plugin).__name__, result.secret_value, index)


def load_presidio():
    global ANALYZER
    if ANALYZER is None:
        from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        import tldextract
        from tldextract.suffix_list import extract_tlds_from_suffix_list
        from tldextract.tldextract import _PublicSuffixListTLDExtractor

        offline = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
        snapshot = artifact(REFERENCE, "PSL")
        if snapshot:
            public, private = extract_tlds_from_suffix_list(snapshot.read_text(encoding="utf-8"))
            offline._extractor = _PublicSuffixListTLDExtractor(
                public_tlds=public, private_tlds=private, extra_tlds=[], include_psl_private_domains=False,
            )
        tldextract.extract = offline
        registry = RecognizerRegistry()
        registry.load_predefined_recognizers(languages=["en"])
        allowed = {"SpacyRecognizer"}
        registry.recognizers = [rule for rule in registry.recognizers if rule.name in allowed]
        nlp = NlpEngineProvider(nlp_configuration={
            "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": "en_core_web_lg"}],
        }).create_engine()
        ANALYZER = AnalyzerEngine(registry=registry, nlp_engine=nlp, supported_languages=["en"])
    return ANALYZER


def presidio_names(text: str) -> list[str]:
    analyzer = load_presidio()
    return [text[result.start:result.end] for result in analyzer.analyze(
        text, language="en", entities=["PERSON"], score_threshold=TOOLS.presidio_score)]


def dependency_findings(path: PurePosixPath, part: Content, found: Observations, reasons: list[str],
                        timing: ScanTiming) -> None:
    name = PurePosixPath(part.member).name if part.member else path.name
    try:
        full = (part.member or str(path)).replace("\\", "/")
        if full.endswith("var/lib/dpkg/status"):
            from .reference import dpkg_status, os_release

            release = None
            prefix = str(path)[: -len("var/lib/dpkg/status")]
            for candidate in ("etc/os-release", "usr/lib/os-release", "etc/debian_version"):
                sibling = INVENTORY.get(prefix + candidate)
                if sibling is not None and not part.member:
                    try:
                        data, _ = read_entry(ROOT, sibling, 64 * 1024)
                        release = os_release(data.decode("utf-8", "replace"))
                    except OSError:
                        release = None
                    if release:
                        break
            if not release:
                reasons.append("Installed-package list found, but the distribution release could not be determined")
                return
            manifest = (release, dpkg_status(part.text), False)
        else:
            manifest = dependencies(name, part.text)
        if manifest is None:
            return
        ecosystem, pinned, incomplete = manifest
        if incomplete:
            reasons.append("Unpinned or unsupported dependency entries were not matched against OSV")
        if not ecosystem:
            return
        with timing.measure("rules") as lookup_window:
            matches = advisories(REFERENCE, ecosystem, pinned[:20_000], fixes_only=TOOLS.osv_fixes_only)
        if matches is None:
            reasons.append(f"Offline OSV snapshot missing for {ecosystem}")
            return
        merge_windows(timing.windows, {"osv": lookup_window})
        timing.busy["osv"] = timing.busy.get("osv", 0) + (lookup_window[1] - lookup_window[0])
        timing.count("osv")
        if len(pinned) > 20_000:
            reasons.append("Offline advisory lookup was capped")
        for (package, version), ids in matches.items():
            from .placeholder import Judgment
            listed = ", ".join(sorted(ids)[:12]) + (f" and {len(ids) - 12} more" if len(ids) > 12 else "")
            for identity in ids:
                found.record("Security", "osv-dependency", Judgment("real", "pinned version in an affected range", identity),
                             f"{ecosystem}:{package}@{version}:{identity}", column=f"{package}@{version}", severity="medium",
                             rationale=f"The pinned {ecosystem} dependency {package} {version} falls in the affected range of offline OSV advisories {listed}.",
                             display=identity, confidence="medium")
    except (ValueError, TypeError, AttributeError, OSError, KeyError, SQLiteError):
        reasons.append("Dependency manifest could not be interpreted")


def gitleaks(parts: list[tuple[Entry, Observations, str]]) -> None:
    if not parts:
        return
    payload = io.BytesIO()
    ranges = []
    next_line = 1
    for entry, obs, text in parts:
        body = text.encode("utf-8", "replace")
        if payload.tell() + len(body) > MAX_RULE_INPUT:
            raise Bounded("Gitleaks batch byte limit reached")
        ranges.append(next_line)
        payload.write(body)
        payload.write(b"\n\n")
        next_line += body.count(b"\n") + 2
    code, result = external("/usr/bin/prlimit", [
        "--as=8589934592", "--", str(BASE / "tools/bin/gitleaks"), "stdin", "--no-banner", "--log-level", "error", "--ignore-gitleaks-allow",
        "--report-format", "json", "--report-path", "-", "--exit-code", "10", "--timeout", "20",
    ], payload.getvalue(), 25, MAX_RULE_INPUT)
    if code not in (0, 10):
        raise Bounded("Gitleaks process failed")
    for hit in json.loads(result or b"[]") or []:
        if not TOOLS.gitleaks_generic and hit.get("RuleID") == "generic-api-key":
            continue
        line = hit["StartLine"]
        position = bisect.bisect_right(ranges, line) - 1
        if position < 0:
            continue
        _, obs, _ = parts[position]
        value = hit.get("Secret", "")
        if value:
            obs.external_secret("Gitleaks 8.30.1", str(hit.get("RuleID", "gitleaks"))[:80], value, line - ranges[position] + 1)


def timed_names(timing: ScanTiming):
    """Presidio name recognition, timed on its own. It runs inside the built-in rules, whose busy time includes it."""
    def recognize(text: str) -> list[str]:
        timing.count("presidio")
        with timing.measure("presidio"):
            return presidio_names(text)
    return recognize


def timed_parts(parts, timing: ScanTiming):
    # Parsing is lazy for archives and databases, with rule checks between yielded parts.
    iterator = iter(parts)
    while True:
        with timing.measure("extraction"):
            part = next(iterator, None)
        if part is None:
            return
        yield part


def inspect_entry(entry: Entry, observations_factory=Observations, *, timing: ScanTiming | None = None
                  ) -> tuple[dict, list[Observations], list[tuple[Entry, Observations, str]], list[dict]]:
    timing = timing or ScanTiming()
    mode = entry.mode
    obs = observations_factory(KEY, entry.name, "", "Filesystem", builtin_confidence=TOOLS.builtin_confidence)
    if stat.S_ISDIR(mode):
        with timing.measure("rules", "builtin"):
            obs.metadata(mode, 0, True, entry.mtime)
        return coverage(entry, "inspected", [], kind="Directory"), [obs], [], []
    if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
        reason = "Symbolic link not followed" if stat.S_ISLNK(mode) else "Special file not opened"
        return coverage(entry, "skipped", [reason], kind="Filesystem"), [], [], []
    try:
        with timing.measure("extraction"), READ_SLOTS.reserve():
            data, truncated = read_entry(ROOT, entry, SETTINGS.file_bytes)
    except OSError:
        with timing.measure("rules", "builtin"):
            obs.metadata(mode, entry.size, False, entry.mtime)
        return coverage(entry, "failed", ["File unreadable or changed"], kind="Filesystem"), [obs], [], []

    reasons = ["File byte limit reached"] if truncated else []
    members: list[dict] = []
    observations = [obs]
    secrets = []
    saw_content = False
    kinds = set()
    budget = Budget(SETTINGS, EXPANSION, len(data))
    path = PurePosixPath(entry.name)
    object_path = len(path.parts) >= 4 and path.parts[-4:-2] == (".git", "objects")
    object_path = object_path and all(c in "0123456789abcdef" for c in path.parts[-2] + path.name)
    if object_path:
        try:
            with timing.measure("extraction"):
                parts = [git_object(entry, data)]
        except (zlib.error, Bounded):
            parts = [Content("", "Git history", reason="Git object could not be decoded within limits", skipped=True)]
    elif path.name.endswith(".pack") and ".git" in path.parts:
        parts = pack_contents(data, budget)
    else:
        companions = {}
        if path.suffix.lower() == ".duckdb":
            sibling = INVENTORY.get(entry.name + ".wal")
            if sibling is not None:
                try:
                    with READ_SLOTS.reserve():
                        companions[".wal"], _ = read_entry(ROOT, sibling, SETTINGS.file_bytes)
                except OSError:
                    reasons.append("DuckDB write-ahead log could not be read")
        parts = parse(data, entry.name, "", budget, companions=companions)
    for part in timed_parts(parts, timing):
        timing.count("extraction")
        kinds.add(part.kind)
        if part.reason:
            reasons.append(part.reason)
        if not part.skipped:
            saw_content = True
        if part.member:
            member_status = "skipped" if part.skipped else "partial" if part.reason else "inspected"
            members.append(coverage(entry, member_status, [part.reason] if part.reason else [],
                                    masked_path(part.member), part.kind))
        if part.skipped:
            continue
        found = observations_factory(KEY, entry.name, part.member, part.kind, part.records,
                                     builtin_confidence=TOOLS.builtin_confidence, allowlist=ALLOWLIST,
                                     text_hint=(part.text or "")[:200_000], custom=CUSTOM)
        observations.append(found)
        if TOOLS.presidio_enabled and TOOLS.presidio_names and found.role == "document":
            found.ner = timed_names(timing)
        timing.count("builtin")
        with timing.measure("rules", "builtin"):
            found.text(part.text or "", part.health, tabular=bool(part.tables))
            for table in part.tables:
                try:
                    found.table(table.name, table.headers, table.rows, total=table.total)
                except (ValueError, TypeError, OverflowError, MemoryError) as error:
                    reasons.append("Table rows could not be fully read")
                except Exception as error:  # Database drivers raise their own error types.
                    if type(error).__module__.split(".")[0] not in {"duckdb", "sqlite3", "csv", "_csv"}:
                        raise
                    reasons.append("Table rows could not be fully read")
        if part.text and TOOLS.osv_enabled:
            dependency_findings(path, part, found, reasons, timing)
        if part.text and TOOLS.detect_secrets_enabled and found.role not in {"generated", "data", "document", "prose"}:
            try:
                timing.count("detect-secrets")
                with timing.measure("rules", "detect-secrets"):
                    detect_secret_rules(entry.name, part.text, found)
            except (ImportError, ValueError, RuntimeError):
                reasons.append("detect-secrets rule pack failed")
        if part.text and TOOLS.gitleaks_enabled and found.role not in {"data", "prose"}:
            rule_bytes = part.text.encode("utf-8", "replace")
            if len(rule_bytes) > MAX_RULE_INPUT - 2:
                reasons.append("Gitleaks input capped")
            secrets.append((entry, found, rule_bytes[:MAX_RULE_INPUT - 2].decode("utf-8", "ignore")))
            timing.count("gitleaks")
    with timing.measure("rules", "builtin"):
        obs.metadata(mode, entry.size, saw_content, entry.mtime)
        if ("SQL dump" not in kinds and not obs.findings and entry.size
                and any(tag in path.name.lower() for tag in ("backup", "export", "dump"))):
            from .placeholder import Judgment
            obs.record("Security", "export-like-name", Judgment("review", "file name suggests an export or backup"),
                       severity="low", confidence="low", rationale="The filename suggests an export or backup worth reviewing.")
    state = "skipped" if not saw_content else "partial" if reasons else "inspected"
    row = coverage(entry, state, reasons, kind=", ".join(sorted(kinds)) or "Archive")
    from .deepdb import deep_candidate
    candidate = deep_candidate(entry.name, data)
    if candidate:
        row["deep_candidate"] = candidate
    return row, observations, secrets, members


def inspect_chunk(entries: list[Entry]) -> list[dict]:
    signal.alarm(SETTINGS.parser_seconds)
    try:
        timing = ScanTiming()
        parsed = [inspect_entry(entry, timing=timing) for entry in entries]
        if TOOLS.gitleaks_enabled:
            by_file = {row[0]["id"]: row[0] for row in parsed}
            batch = []
            length = 0

            def run_leaks(candidates):
                if not candidates:
                    return
                try:
                    with timing.measure("rules", "gitleaks"):
                        gitleaks(candidates)
                except (ValueError, OSError, Bounded, subprocess.TimeoutExpired):
                    for _, obs, _ in candidates:
                        row = by_file[obs.file_id]
                        if "Gitleaks failed or exceeded a limit" not in row["reasons"]:
                            row["reasons"].append("Gitleaks failed or exceeded a limit")
                        if row["status"] == "inspected":
                            row["status"] = "partial"

            for _, _, candidates, _ in parsed:
                for candidate in candidates:
                    size = len(candidate[2].encode("utf-8", "replace")) + 2
                    if length + size > MAX_RULE_INPUT:
                        run_leaks(batch)
                        batch = []
                        length = 0
                    batch.append(candidate)
                    length += size
            run_leaks(batch)
        results = []
        for row, observations, _, members in parsed:
            findings = [item for observation in observations for item in observation.findings]
            contexts = {}
            for observation in observations:
                contexts.update(observation.contexts())
            omitted = sum(observation.omitted for observation in observations)
            if omitted:
                row["status"] = "partial"
                row["reasons"].append(f"Finding limit omitted {omitted} additional rule matches")
            row["reasons"].sort()
            results.append({"type": "item", "coverage": row, "members": members, "findings": findings, "contexts": contexts})
        results.append({"type": "timing", "windows": timing.windows, "busy": timing.busy, "checked": timing.checked})
        return results
    finally:
        signal.alarm(0)


def queue_chunks(entries: list[Entry]) -> deque:
    work = deque()
    small = []
    for entry in sorted(entries, key=lambda item: (item.size > 128 * 1024, item.name)):
        compound = PurePosixPath(entry.name.lower()).suffix in {
            ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z", ".pdf", ".docx", ".xlsx", ".pptx", ".pack",
        }
        if small and (len(small) >= 12 or compound or entry.size > 128 * 1024):
            work.append((small, 0))
            small = []
        if compound or entry.size > 128 * 1024:
            work.append(([entry], 0))
        else:
            small.append(entry)
    if small:
        work.append((small, 0))
    return work


def process(entries: list[Entry], root: int, limits: Limits, key: bytes, reference: Path,
            tool_settings: ToolSettings | None) -> None:
    ctx = multiprocessing.get_context("fork")
    expansion = SharedExpansion(limits.expansion_bytes)
    read_slots = ReadSlots(limits.reads)
    work = queue_chunks(entries)
    worker_count = min(limits.workers, max(1, len(work)))
    pool = None
    pending = []
    args = (root, limits, key, expansion, reference, read_slots, tool_settings)
    initialize(*args)
    if TOOLS.presidio_enabled and worker_count > 1:
        try:
            # Load the read-only language model before fork so its weights can be shared.
            load_presidio()
        except (ImportError, MemoryError, OSError, RuntimeError, ValueError):
            pass
    reported = time.monotonic()
    try:
        while work or pending:
            if time.monotonic() - reported >= 2:
                reported = time.monotonic()
                emit(active_items(pending, reported))
            if pool is None:
                pool = ctx.Pool(worker_count, initializer=initialize,
                                initargs=args, maxtasksperchild=64)
            while work and len(pending) < worker_count * 2:
                items, retries = work.popleft()
                pending.append((pool.apply_async(inspect_chunk, (items,)), items, retries, time.monotonic()))
            completed = False
            for result, items, retries, submitted in list(pending):
                if result.ready():
                    completed = True
                    pending.remove((result, items, retries, submitted))
                    try:
                        rows = result.get()
                    except Exception:
                        retry_or_fail(work, items, retries)
                    else:
                        for row in rows:
                            emit(row)
                elif time.monotonic() - submitted > limits.parser_seconds * 2 + 10:
                    pool.terminate()
                    pool.join()
                    pool = None
                    for _, abandoned, attempt, _ in pending:
                        retry_or_fail(work, abandoned, attempt)
                    pending.clear()
                    break
            if pending and not completed:
                time.sleep(0.015)
    finally:
        if pool is not None:
            pool.terminate()
            pool.join()
        expansion.close()
        read_slots.close()


def active_items(pending: list, now: float, *, slow: float = 3.0, limit: int = 5) -> dict:
    """Files the workers have been reading for more than a few seconds, longest first, for the progress panel."""
    slow_chunks = sorted((item for item in pending if now - item[3] >= slow), key=lambda item: item[3])[:limit]
    return {"type": "active", "items": [
        {"path": masked_path(items[0].name), "bytes": sum(entry.size for entry in items), "files": len(items),
         "seconds": round(now - submitted)} for _, items, _, submitted in slow_chunks]}


def retry_or_fail(work: deque, entries: list[Entry], retries: int) -> None:
    for entry in entries:
        if retries == 0:
            work.appendleft(([entry], 1))
        else:
            emit({"type": "item", "coverage": coverage(entry, "failed", ["Worker failed after one retry"]),
                  "members": [], "findings": []})


def scan(root: int, limit: Limits, key: bytes, reference: Path, tool_settings: ToolSettings | None = None) -> None:
    global KEY
    KEY = key
    timing = ScanTiming()
    started = time.monotonic()
    with timing.measure("inventory"):
        root_before = Entry.from_stat("", os.fstat(root))
        before, gaps = inventory(root, limit.max_files)
        files, folders, total_bytes = inventory_totals(before)
    emit({"type": "inventory", "count": len(before), "files": files, "folders": folders, "bytes": total_bytes,
          "duration": time.monotonic() - started, "windows": timing.windows})
    for name, reason in gaps.items():
        entry = Entry(name, 0, 0, 0, 0, 0)
        emit({"type": "item", "coverage": coverage(entry, "failed", [reason]), "members": [], "findings": []})
    INVENTORY.update(before)
    process([entry for name, entry in before.items() if name not in gaps], root, limit, key, reference, tool_settings)
    with timing.measure("integrity"):
        after, failures = inventory(root, limit.max_files)
        changed = sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))
        if root_before != Entry.from_stat("", os.fstat(root)):
            changed.insert(0, "")
    emit({"type": "integrity", "unchanged": not (changed or failures or gaps),
          "verified": not (failures or gaps), "changes": [
              {"path": masked_path(name), "file_id": opaque(key, "file", name)} for name in changed
          ], "peak_memory_bytes": peak_memory(), "windows": timing.windows})


def peak_memory() -> int | None:
    try:
        path = Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1].lstrip("/")
        return int((Path("/sys/fs/cgroup") / path / "memory.peak").read_text())
    except (OSError, ValueError, IndexError):
        return None


def main() -> int:
    global CUSTOM
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["scan", "preview", "locate", "spotcheck", "paths", "contexts", "sample"])
    parser.add_argument("root")
    parser.add_argument("--workers", type=int)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--file-id")
    parser.add_argument("--evidence")
    parser.add_argument("--fallback-config", type=Path)
    parser.add_argument("--tool-settings")
    parser.add_argument("--custom-patterns", type=Path, help="Path of the operator's custom-pattern file.")
    args = parser.parse_args()
    os.umask(0o077)
    for family in (socket.AF_INET, socket.AF_INET6, socket.AF_PACKET):
        try:
            with socket.socket(family):
                return 77
        except OSError:
            continue
    try:
        root = open_root(approved_root(args.root))
        paths = Paths(config=args.config)
        limits = paths.limits()
        tools = ToolSettings.model_validate_json(args.tool_settings) if args.tool_settings else None
        if args.action in {"scan", "spotcheck", "contexts", "sample"}:
            from .custom_rules import matcher_from_file

            CUSTOM = matcher_from_file(args.custom_patterns)
            if __name__ == "__main__":
                # spotcheck imports auditor.worker as a separate module object; give it the same patterns.
                from . import worker as imported

                imported.CUSTOM = CUSTOM
        if args.workers:
            from dataclasses import replace
            limits = replace(limits, workers=max(1, args.workers))
        try:
            if args.action == "scan":
                scan(root, limits, paths.evidence_key(create=False), args.reference, tools)
            elif args.action == "preview":
                first, gaps = inventory(root, limits.max_files)
                time.sleep(0.35)
                second, later = inventory(root, limits.max_files)
                files, folders, size = inventory_totals(second)
                emit({"count": files, "folders": folders, "bytes": size,
                      "changing": first != second, "partial": bool(gaps or later)})
            elif args.action == "sample":
                from .spotcheck import RULE_TEST_VALUES, sample

                request = json.loads(args.evidence or "{}")
                values_file = request.pop("values_file", None) if isinstance(request, dict) else None
                if values_file:
                    # Listed values travel in an owner-only state file, never on the command line or in the journal;
                    # only its path is passed.
                    values_path = Path(values_file)
                    if values_path.name != RULE_TEST_VALUES or not values_path.is_absolute():
                        raise ValueError("Invalid values file")
                    request["values"] = json.loads(values_path.read_text(encoding="utf-8"))
                emit({"items": sample(root, limits, paths.evidence_key(create=False), args.reference, request, tools)})
            elif args.action in {"spotcheck", "paths", "contexts"}:
                from .evidence_source import verified_paths
                from .spotcheck import check

                key_sources = [paths]
                if args.fallback_config == BASE / ".private":
                    key_sources.append(Paths(config=args.fallback_config))
                keys = set()
                for source in key_sources:
                    try:
                        keys.add(source.evidence_key(create=False))
                    except (OSError, ValueError):
                        continue
                if not keys:
                    raise ValueError("No saved evidence key is available")
                requests = json.loads(args.evidence or "{}")
                if args.action == "spotcheck":
                    items = check(root, limits, list(keys), args.reference, requests, tools)
                elif args.action == "contexts":
                    from .spotcheck import contexts

                    items = contexts(root, limits, list(keys), args.reference, requests, tools)
                else:
                    items = verified_paths(root, limits.max_files, list(keys), requests)
                emit({"items": items})
            else:
                key = paths.evidence_key(create=False)
                entries, _ = inventory(root, limits.max_files)
                for name in entries:
                    if opaque(key, "file", name) == args.file_id:
                        print(json.dumps(str(Path(args.root) / name), ensure_ascii=True), flush=True)
                        return 0
                return 3
        finally:
            os.close(root)
    except (OSError, ValueError, MemoryError):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
