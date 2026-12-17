"""Select and verify an audit's local, read-only evidence source."""

import json
from pathlib import Path

from .config import BASE, CORPUS, CORPUS_SCOPE, FIXTURES, JOB_ID, TARGET, Paths, approved_root
from .custom_rules import FILE as CUSTOM_FILE
from .detect import opaque
from .inventory import inventory
from .isolation import worker_process

BOOTSTRAP = BASE / ".private"


def audit_source(job: dict, dashboard_root: Path, paths: Paths) -> tuple[Path, Path | None]:
    if job["scope"] == "Auditor/Target":
        if dashboard_root != TARGET:
            raise ValueError("The production input is unavailable in this dashboard.")
        root = TARGET
    elif job["scope"] == CORPUS_SCOPE:
        if CORPUS is None or dashboard_root not in {TARGET, CORPUS}:
            raise ValueError("The test corpus is unavailable in this dashboard.")
        root = CORPUS
    elif job["scope"] != "Synthetic fixtures":
        raise ValueError("The saved input scope is invalid.")
    elif job.get("fixture_root"):
        relative = Path(job["fixture_root"])
        if relative.is_absolute():
            raise ValueError("The saved fixture path is invalid.")
        root = approved_root(FIXTURES / relative)
        if not root.is_relative_to(FIXTURES):
            raise ValueError("The saved fixture path is invalid.")
    else:
        root = dashboard_root if dashboard_root != TARGET else FIXTURES / "corpus"
    legacy = BOOTSTRAP if paths.state == BASE / "state" and paths.config != BOOTSTRAP else None
    return root, legacy


class RestoreUnavailable(Exception):
    """A database could not be rechecked within the offline restore limits."""


def database_examples(job: dict, root: Path, paths: Paths, evidence: dict, timeout: int) -> list:
    from .deepdb import candidates
    from .isolation import deep_process
    from .jobs import new_id

    limits = paths.limits()
    if not limits.deep_database:
        raise RestoreUnavailable("Deep database mode is disabled. Enable it to verify database examples.")
    wanted = [dict(item, evidence=evidence[item["file_id"]]) for item in candidates(job)
              if item["file_id"] in evidence]
    if len(wanted) != len(evidence):
        raise RestoreUnavailable("The saved audit lacks the database restore details needed for this example.")
    with deep_process(root, paths, "auditor-evidence-" + new_id(), wanted, min(timeout, limits.deep_database_seconds)) as process:
        output, _ = process.communicate(timeout=timeout + 45)
        if process.returncode:
            raise RestoreUnavailable("The offline database worker could not verify this example.")
    items = []
    for line in output.splitlines():
        result = json.loads(line)
        if result["status"] != "restored":
            raise RestoreUnavailable("The database could not be restored. Check the local database tools and source backup.")
        items.extend(result["items"])
    return items


def query_source(action: str, job: dict, dashboard_root: Path, paths: Paths, evidence: dict, timeout: int):
    from .jobs import new_id

    root, legacy = audit_source(job, dashboard_root, paths)
    samples = []
    if action == "spotcheck":
        if not 1 <= sum(map(len, evidence.values())) <= 12:
            raise ValueError("Invalid evidence request")
        findings = {item["id"]: item for item in job["findings"]}
        deep, regular = {}, {}
        for file_id, ids in evidence.items():
            for identity in ids:
                finding = findings.get(identity, {})
                if finding.get("deep") and finding.get("file_id") == file_id:
                    deep.setdefault(file_id, {})[identity] = finding.get("value_refs", [])
                else:
                    regular.setdefault(file_id, []).append(identity)
        if deep:
            samples = database_examples(job, root, paths, deep, timeout)
        if not regular:
            return samples
        evidence = regular
    with worker_process(action, root, paths, "auditor-evidence-" + new_id(), evidence=evidence,
                        fallback_config=legacy, tool_settings=job.get("tool_settings") if action in {"spotcheck", "contexts"} else None,
                        custom_patterns=paths.state / CUSTOM_FILE if action in {"spotcheck", "contexts"} else None) as process:
        output, _ = process.communicate(timeout=timeout)
        if process.returncode:
            raise ValueError("The saved source could not be opened by the offline worker.")
        items = json.loads(output)["items"]
        return samples + items if samples else items


def verified_paths(root: int, max_files: int, keys: list[bytes], identities: dict) -> dict[str, str]:
    if not isinstance(identities, dict) or len(identities) > 250 or not all(JOB_ID.fullmatch(key) for key in identities):
        raise ValueError("Invalid path lookup")
    entries, _ = inventory(root, max_files)
    result = {}
    for name in entries:
        for key in keys:
            identity = opaque(key, "file", name)
            if identity in identities:
                # File names can contain byte sequences JSON cannot return as Unicode.
                result[identity] = name.encode("utf-8", errors="replace").decode("utf-8")
        if len(result) == len(identities):
            break
    return result


def masked(text: str | None) -> bool:
    return bool(text and ("[masked]" in text or "�" in text))


def needs_path_lookup(path: str) -> bool:
    return masked(path) or any(len(component) == 150 for component in path.split("/"))


def display_paths(rows: list[dict], recovered: dict) -> None:
    for row in rows:
        file_id = row.get("file_key", row.get("file_id", row.get("id", ""))).partition("|")[0]
        previous = row["path"]
        original = recovered.get(file_id)
        row["path"] = original or ("Relative source path unavailable" if needs_path_lookup(previous) else previous)
        member = row.get("member")
        if "file_key" in row:
            filename = (original or previous).rsplit("/", 1)[-1]
            if member and not needs_path_lookup(member):
                row["filename"] = member.rsplit("/", 1)[-1]
            elif original or (filename != "(input root)" and not needs_path_lookup(filename)):
                row["filename"] = filename
        if masked(member):
            row["member"] = "Archive or document member"
        for issue in row.get("issues", []):
            components = issue["location"].split(" · ")
            suffix = [part for part in components[1:] if not masked(part)]
            issue["location"] = " · ".join([row["path"], *suffix])
