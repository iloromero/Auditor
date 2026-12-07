"""Resolve a finding group's original examples inside an offline, read-only worker.

Returns up to three original values (real-looking first) with the source line, for the authenticated dashboard only.
Nothing returned here is persisted.
"""

import stat
from dataclasses import replace
from pathlib import PurePosixPath

from .config import JOB_ID
from .detect import WEB_ROOT, opaque
from .inventory import inventory, read_entry

ORDER = {"real": 0, "review": 1, "placeholder": 2, "not_sensitive": 3}
DETAILS = {
    "database-file": "A database file. Its rows were inspected separately; see the other findings for this file.",
    "unsafe-serialized-object": "A pickle or joblib file. Auditor extracted its strings without loading it.",
    "credential-file": "A file type commonly used to store credentials.",
    "authorized-keys": "An SSH authorized_keys file.",
}


def check(root, limits, keys, reference, requests, tool_settings=None):
    from . import worker

    if not isinstance(requests, dict) or not 1 <= len(requests) <= 12:
        raise ValueError("Invalid evidence request")
    if any(not JOB_ID.fullmatch(file_id) or not isinstance(ids, list) or not ids
           or not all(isinstance(identity, str) and JOB_ID.fullmatch(identity) for identity in ids)
           for file_id, ids in requests.items()):
        raise ValueError("Invalid evidence request")
    if sum(map(len, requests.values())) > 12:
        raise ValueError("Evidence request exceeds its limit")

    results = []
    selected = []
    entries, _ = inventory(root, limits.max_files)
    for name, entry in entries.items():
        for key in keys:
            if opaque(key, "file", name) in requests:
                selected.append((entry, key))
    expansion = worker.SharedExpansion(min(limits.expansion_bytes, 256 * 1024**2))
    reads = worker.ReadSlots(1)
    try:
        worker.initialize(root, replace(limits, workers=1), keys[0], expansion, reference, reads, tool_settings)
        worker.INVENTORY.update(entries)
        worker.signal.alarm(min(limits.parser_seconds, 35))
        for entry, key in selected:
            worker.KEY = key
            wanted = set(requests[opaque(key, "file", entry.name)])
            _, observations, candidates, _ = worker.inspect_entry(entry)
            if worker.TOOLS.gitleaks_enabled and candidates and not wanted <= {gid for obs in observations for gid in obs.groups}:
                try:
                    worker.gitleaks(candidates)
                except Exception:  # noqa: BLE001 - optional corroboration only
                    pass
            for obs in observations:
                for group_id in wanted & set(obs.groups):
                    group = obs.groups[group_id]
                    raw = obs.raw.get(group_id, {})
                    values = sorted(raw.get("values", []), key=lambda item: ORDER.get(item[1], 4))[:3]
                    if not values:
                        detail = DETAILS.get(group["rule"], group.get("rationale"))
                        if group["rule"] == "world-readable":
                            detail = f"Verified file permissions {stat.S_IMODE(entry.mode):04o}."
                        elif group["rule"] == "web-backup":
                            location = PurePosixPath(entry.name)
                            directory = next((part for part in location.parts if part.lower() in WEB_ROOT), "")
                            detail = f"Verified {location.name} under the {directory} web directory."
                        results.append({"evidence_id": group_id, "path": entry.name, "member": obs.member or None,
                                        "line": group.get("line"), "column": group.get("column"), "value": None,
                                        "excerpt": excerpt(obs.lines, group.get("line")), "detail": detail})
                        continue
                    for value, verdict, line in values:
                        line = line or group.get("line")
                        results.append({"evidence_id": group_id, "path": entry.name, "member": obs.member or None,
                                        "line": line, "column": group.get("column"),
                                        "value": str(value)[:4096] or None, "excerpt": excerpt(obs.lines, line),
                                        "detail": f"Rule verdict for this value: {verdict.replace('_', ' ')}"})
    finally:
        worker.signal.alarm(0)
        reads.close()
        expansion.close()
    return [{key: value.encode("utf-8", "replace").decode("utf-8") if isinstance(value, str) else value
             for key, value in row.items()} for row in results]


def contexts(root, limits, keys, reference, requests, tool_settings=None):
    """Re-collect raw model-review context for a resumed review. Returned over the pipe only, never stored."""
    from . import worker

    if not isinstance(requests, dict) or not 1 <= len(requests) <= 400 or not all(JOB_ID.fullmatch(f) for f in requests):
        raise ValueError("Invalid context request")
    entries, _ = inventory(root, limits.max_files)
    selected = [(entry, key) for name, entry in entries.items() for key in keys if opaque(key, "file", name) in requests]
    expansion = worker.SharedExpansion(min(limits.expansion_bytes, 512 * 1024**2))
    reads = worker.ReadSlots(1)
    output = {}
    try:
        worker.initialize(root, replace(limits, workers=1), keys[0], expansion, reference, reads, tool_settings)
        worker.INVENTORY.update(entries)
        for entry, key in selected:
            worker.KEY = key
            worker.signal.alarm(min(limits.parser_seconds, 60))
            try:
                _, observations, _, _ = worker.inspect_entry(entry)
            except (TimeoutError, OSError, ValueError):
                continue
            finally:
                worker.signal.alarm(0)
            for obs in observations:
                output.update(obs.contexts())
    finally:
        reads.close()
        expansion.close()
    return output


def excerpt(lines, line):
    if not line or not lines or not 1 <= line <= len(lines):
        return None
    text = lines[line - 1]
    return text[:4096]


SAMPLE_FILES = 200
SAMPLE_SECONDS = 30
SAMPLE_FIELDS = ("rule", "path", "member", "column", "value_refs", "custom_id", "title", "category", "severity",
                 "verdict", "examples", "counts", "line")
RULE_TEST_VALUES = "rule-test-values.json"  # owner-only state file holding a rule test's listed values
SEARCH_SECONDS = 15
SEARCH_BYTES = 8 * 1024**2
SAMPLE_VALUES = 10


def files_containing(root, entries, names: list[str], values: list[str]) -> tuple[list[str], dict[str, int], int, bool]:
    """Matching files whose text contains one of the listed values, ignoring letter case.

    Reads plain files up to SEARCH_BYTES each for at most SEARCH_SECONDS. Returns (files, files per value,
    files searched, complete). Archive members and compressed or binary formats are not decoded.
    """
    import time

    found, per_value, searched, started = [], dict.fromkeys(values, 0), 0, time.monotonic()
    for name in names:
        if time.monotonic() - started > SEARCH_SECONDS:
            return found, per_value, searched, False
        try:
            data, _ = read_entry(root, entries[name], SEARCH_BYTES)
        except (OSError, ValueError):
            continue
        searched += 1
        text = data.decode("utf-8", "ignore").casefold()
        hits = [value for value in values if value in text]
        for value in hits:
            per_value[value] += 1
        if hits:
            found.append(name)
    return found, per_value, searched, True


PATTERN_TEST_FILE = "custom-pattern-test.json"  # owner-only state file holding the one draft pattern under test
PATTERN_EXAMPLES = 40
PATTERN_VALUES = 60


def context(line: str, start: int, end: int, width: int = 220) -> tuple[str, int, int]:
    """The line around a match, trimmed to about width characters, with the match's new offsets."""
    if len(line) <= width:
        return line, start, end
    left = max(0, min(start - 60, len(line) - width))
    piece = line[left:left + width]
    prefix = "…" if left else ""
    return prefix + piece + ("…" if left + width < len(line) else ""), start - left + len(prefix), min(end, left + width) - left + len(prefix)


def pattern_search(root, entries, names: list[str], matcher, documents: list[str] = ()) -> tuple[list[str], list[str], dict]:
    """Search the plain text of every file for the one custom pattern under test, line by line as audits do.

    Returns (files with matches, files that look binary or compressed, details with counts, distinct values and
    examples with their line). Files named like documents or archives (globs in documents), and files with NUL bytes,
    are counted as binary and not searched: their raw bytes are compressed or encoded, so only the audit engine
    reads them correctly. Reads up to SEARCH_BYTES per file for at most SEARCH_SECONDS.
    """
    import fnmatch
    import time
    from collections import Counter

    item, compiled = matcher.items[0]
    loose = None
    if item.case_sensitive:
        from .custom_rules import compile_pattern

        loose = compile_pattern(item.model_copy(update={"case_sensitive": False}))
    found, binary, examples = [], [], []
    values, files_per_value = Counter(), Counter()
    searched, matches, case_files, started, complete = 0, 0, 0, time.monotonic(), True
    for name in names:
        if time.monotonic() - started > SEARCH_SECONDS:
            complete = False
            break
        if any(fnmatch.fnmatch(name.rsplit("/", 1)[-1].lower(), glob) for glob in documents):
            searched += 1
            binary.append(name)
            continue
        try:
            data, _ = read_entry(root, entries[name], SEARCH_BYTES)
        except (OSError, ValueError):
            continue
        searched += 1
        if b"\0" in data[:8192]:
            binary.append(name)
            continue
        text = data.decode("utf-8", "ignore")
        if not compiled.search(text):
            if loose is not None and loose.search(text):
                case_files += 1
            continue
        here, seen = 0, set()
        for number, line in enumerate(text.splitlines(), 1):
            for match in compiled.finditer(line):
                value = (match[1] or "").strip()
                if not value:
                    continue
                matches += 1
                here += 1
                values[value] += 1
                if value.casefold() not in seen:
                    seen.add(value.casefold())
                    files_per_value[value] += 1
                if here <= 3 and len(examples) < PATTERN_EXAMPLES:
                    shown, begin, finish = context(line, match.start(1), match.end(1))
                    examples.append({"path": name, "line": number, "value": value[:300], "text": shown,
                                     "start": begin, "end": finish})
        if here:
            found.append(name)
    details = {"searched": searched, "complete": complete, "files_with_matches": len(found), "matches": matches,
               "binary_files": len(binary), "case_insensitive_files": case_files,
               "values": [{"value": value[:300], "count": count, "files": files_per_value[value]}
                          for value, count in values.most_common(PATTERN_VALUES)],
               "examples": examples, "files": found[:5000]}
    return found, binary, details


def spread(names: list[str], count: int) -> list[str]:
    """Up to count names, evenly spread over the sorted list."""
    if count <= 0 or not names:
        return []
    step = max(1, len(names) / count)
    return [names[int(index * step)] for index in range(min(count, len(names)))]


def sample(root, limits, key, reference, request, tool_settings=None):
    """Scan a small, evenly spread sample of files matching a path glob, for "Test rule" in Settings.

    Returns file counts and the sample's finding groups with their detected values, for the operator to see exactly
    what a rule's Values must equal. Files that contain one of the rule's listed values come first. Nothing is
    stored. Gitleaks is skipped to keep the check quick.
    """
    import fnmatch
    import time

    from . import worker

    if not isinstance(request, dict) or not isinstance(request.get("pattern"), str) or len(request["pattern"]) > 500:
        raise ValueError("Invalid sample request")
    pattern = request["pattern"] or "*"
    limit = request.get("limit", SAMPLE_FILES)
    if type(limit) is not int or not 1 <= limit <= SAMPLE_FILES:
        raise ValueError("Invalid sample size")
    entries, _ = inventory(root, limits.max_files)
    files = sorted(name for name, entry in entries.items() if stat.S_ISREG(entry.mode))
    matching = [name for name in files if fnmatch.fnmatchcase(name, pattern)]
    folded = 0 if matching else sum(fnmatch.fnmatch(name.casefold(), pattern.casefold()) for name in files)
    prefer = request.get("prefer") or []
    if not isinstance(prefer, list) or len(prefer) > 40 or not all(isinstance(item, str) and len(item) <= 60 for item in prefer):
        raise ValueError("Invalid sample preference")
    values = request.get("values") or []
    if (not isinstance(values, list) or len(values) > 50
            or not all(isinstance(item, str) and 0 < len(item) <= 500 for item in values)):
        raise ValueError("Invalid sample values")
    values = sorted({value.strip().casefold() for value in values if value.strip()})
    # Files that contain a listed value first (up to three quarters of the sample), then files of the kinds the
    # rule's finding type usually comes from (up to half of what is left), then an even spread.
    containing, per_value, searched, complete = (files_containing(root, entries, matching, values) if values and matching
                                                 else ([], dict.fromkeys(values, 0), 0, True))
    pattern_details, binary = None, []
    if request.get("pattern_search"):
        # Custom pattern test: files whose text matches come first, then files plain-text search cannot read
        # (documents, archives, databases), which only the audit engine opens.
        from . import worker

        if not worker.CUSTOM or len(worker.CUSTOM.items) != 1:
            raise ValueError("Pattern test needs exactly one pattern")
        containing, binary, pattern_details = pattern_search(root, entries, matching, worker.CUSTOM, prefer)
    chosen = spread(containing, limit * 3 // 4 if len(matching) > limit else limit)
    taken = set(chosen)
    binary_set = set(binary)
    likely = [name for name in matching if name not in taken
              and (name in binary_set or any(fnmatch.fnmatch(name.rsplit("/", 1)[-1], glob) for glob in prefer))]
    room = limit - len(chosen)
    chosen += spread(likely, room // 2 if len(matching) > limit else room)
    taken = set(chosen)
    rest = [name for name in matching if name not in taken]
    chosen += spread(rest, limit - len(chosen))
    result = {"files": len(files), "matching": len(matching), "matching_ignoring_case": folded,
              "scanned": 0, "skipped": 0, "findings": [], "scanned_paths": [],
              "value_search": {"searched": searched, "complete": complete, "containing": len(containing),
                               "per_value": per_value, "files": containing[:20]} if values else None,
              "pattern_search": pattern_details,
              "folders": sorted({name.split("/", 1)[0] for name in files if "/" in name})[:200] if not matching else []}
    if not chosen:
        return result
    expansion = worker.SharedExpansion(min(limits.expansion_bytes, 256 * 1024**2))
    reads = worker.ReadSlots(1)
    settings = tool_settings.model_copy(update={"gitleaks_enabled": False}) if tool_settings else None
    started = time.monotonic()
    try:
        worker.initialize(root, replace(limits, workers=1), key, expansion, reference, reads, settings)
        worker.INVENTORY.update(entries)
        for name in chosen:
            if time.monotonic() - started > SAMPLE_SECONDS:
                result["skipped"] += 1
                continue
            worker.signal.alarm(min(limits.parser_seconds, 20))
            try:
                _, observations, _, _ = worker.inspect_entry(entries[name])
            except (TimeoutError, OSError, ValueError, MemoryError):
                result["skipped"] += 1
                continue
            finally:
                worker.signal.alarm(0)
            result["scanned"] += 1
            result["scanned_paths"].append(name)
            for obs in observations:
                for item in obs.findings:
                    row = {field: item.get(field) for field in SAMPLE_FIELDS}
                    row["verdict"] = item.get("verdict") or item.get("rule_verdict")
                    row["examples"] = [str(example)[:120] for example in (item.get("examples") or [])[:2]]
                    raw = obs.raw.get(item.get("id"), {}).get("values", [])
                    row["values"] = [{"value": str(value)[:300], "line": line, "verdict": verdict}
                                     for value, verdict, line in raw[:SAMPLE_VALUES]]
                    row["distinct"] = (item.get("counts") or {}).get("distinct", len(raw))
                    result["findings"].append(row)
    finally:
        reads.close()
        expansion.close()
    result["findings"] = [{key_: value.encode("utf-8", "replace").decode("utf-8") if isinstance(value, str) else value
                           for key_, value in row.items()} for row in result["findings"][:5000]]
    return result
