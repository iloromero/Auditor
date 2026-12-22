"""Installation paths, resource limits, and private local files."""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import tempfile
from dataclasses import dataclass, fields
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
TARGET = BASE / "Target"
PRIVATE = BASE / ".private"


def test_corpus() -> Path | None:
    """An optional, operator-approved test corpus: one folder inside Target that may be audited on its own.

    Its folder name comes from AUDITOR_TEST_CORPUS or the first line of .private/test-corpus.txt (never from code), so
    each installation names its own. Everything else under Target is production input.
    """
    name = os.environ.get("AUDITOR_TEST_CORPUS", "")
    if not name:
        try:
            name = (PRIVATE / "test-corpus.txt").read_text(encoding="utf-8").splitlines()[0]
        except (OSError, IndexError, UnicodeError):
            name = ""
    name = name.strip()
    if not name or "/" in name or "\\" in name or name in {".", ".."}:
        return None
    return TARGET / name


CORPUS = test_corpus()
CORPUS_SCOPE = "Test corpus"
FIXTURES = BASE / "tests" / "fixtures"
PYTHON = BASE / ".venv" / "bin" / "python"
REFERENCE = BASE / "tools" / "reference"
OPERATOR_CONFIG = Path.home() / ".config" / "auditor"
JOB_ID = re.compile(r"[0-9a-f]{24}\Z")
# Auto never starts more scan workers than this, however many CPUs the machine has.
AUTO_WORKER_CAP = 16
# The most scan workers any setting may ask for. The open-file and task limits below grow with the worker count.
MAX_WORKERS = 256


def descriptor_budget(open_files: int, workers: int) -> int:
    """Open-file limit of the scan coordinator and of each worker.

    The coordinator holds two pipes per pool worker, and every forked worker inherits them (measured: 2 per worker
    plus 9), so each worker keeps its own `open_files` on top, with the same again plus 32 as headroom."""
    return open_files + 4 * workers + 32


def task_budget(workers: int) -> int:
    """TasksMax of the scan unit: processes and threads. A worker is one thread; a Gitleaks run peaks at 7 threads."""
    return max(512, 128 + 16 * workers)


def cgroup_cpu_limit(membership: Path = Path("/proc/self/cgroup"), mount: Path = Path("/sys/fs/cgroup")) -> int | None:
    """CPUs allowed by the cgroup v2 CPU quota of this process or any parent group, or None when unlimited."""
    try:
        line = next(item for item in membership.read_text().splitlines() if item.startswith("0::"))
    except (OSError, StopIteration):
        return None
    group = mount / line[3:].strip().lstrip("/")
    limit = None
    for folder in (group, *group.parents):
        if not folder.is_relative_to(mount):
            break
        try:
            quota, period = (folder / "cpu.max").read_text().split()[:2]
        except (OSError, ValueError):
            continue
        if quota != "max" and int(period) > 0:
            allowed = max(1, -(-int(quota) // int(period)))
            limit = allowed if limit is None else min(limit, allowed)
    return limit


def available_cpus() -> int:
    """Logical CPUs this process may run on: its CPU affinity, reduced by any container or cgroup CPU quota."""
    try:
        count = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        count = os.cpu_count() or 1
    try:
        quota = cgroup_cpu_limit()
    except ValueError:
        quota = None
    return max(1, min(count, quota) if quota else count)


def auto_workers(cpus: int | None = None) -> int:
    """Auto worker count: one CPU kept for the coordinator and dashboard, never more than AUTO_WORKER_CAP."""
    cpus = available_cpus() if cpus is None else cpus
    return max(1, min(cpus - 1, AUTO_WORKER_CAP))


@dataclass(frozen=True)
class Limits:
    workers: int = auto_workers()
    reads: int = 16
    open_files: int = 128
    max_files: int = 250_000
    file_bytes: int = 32 * 1024**2
    archive_bytes: int = 128 * 1024**2
    expansion_bytes: int = 2 * 1024**3
    archive_entries: int = 10_000
    archive_ratio: int = 200
    archive_depth: int = 3
    parser_seconds: int = 90
    worker_memory_mib: int = 2048
    details_per_category: int = 500
    retention_days: int = 90
    history_audits: int = 20
    deep_database: bool = True
    deep_database_seconds: int = 600
    reference_max_age_days: int = 90
    use_gitleaks: bool = True
    use_presidio: bool = True
    use_detect_secrets: bool = True


@dataclass(frozen=True)
class Paths:
    state: Path = BASE / "state"
    output: Path = BASE / "Output"
    config: Path = BASE / ".private"
    reference: Path = REFERENCE

    @property
    def jobs(self) -> Path:
        return self.state / "jobs"

    def prepare(self) -> None:
        for path in (self.state, self.output, self.config, self.jobs):
            if not path.exists():
                path.mkdir(mode=0o700, parents=True, exist_ok=True)
            if path.is_symlink() or not path.is_dir():
                raise ValueError("Unsafe installation directory")
            if stat.S_IMODE(path.stat().st_mode) != 0o700:
                path.chmod(0o700)

    def job(self, job_id: str) -> Path:
        if not JOB_ID.fullmatch(job_id):
            raise ValueError("Invalid audit ID")
        return self.jobs / (job_id + ".json")

    def limits(self) -> Limits:
        data = read_json(self.config / "limits.json", {})
        defaults = Limits()
        for field in fields(defaults):
            value = data.get(field.name, getattr(defaults, field.name))
            default = getattr(defaults, field.name)
            if type(value) is not type(default) or (type(value) is int and value <= 0):
                raise ValueError(f"Invalid limit: {field.name}")
        return Limits(**data)

    def evidence_key(self, *, create: bool = True) -> bytes:
        path = self.config / "evidence.key"
        if create and not path.exists():
            # Link a fully written file into place, including with concurrent CLI entry points.
            fd, name = tempfile.mkstemp(dir=self.config)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(secrets.token_bytes(32))
                try:
                    os.link(name, path)
                except FileExistsError:
                    pass
            finally:
                os.unlink(name)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
            metadata = os.fstat(stream.fileno())
            key = stream.read(33)
        if stat.S_IMODE(metadata.st_mode) != 0o600 or len(key) != 32:
            raise ValueError("Invalid evidence key")
        return key


def installation_paths() -> Paths:
    """Use the operator's private config after the operator creates it."""
    return Paths(config=OPERATOR_CONFIG if OPERATOR_CONFIG.is_dir() else BASE / ".private")


def approved_root(value: str | Path) -> Path:
    """Check lexical containment before any I/O, then open components in the worker."""
    path = Path(os.path.abspath(value))
    if path == TARGET or (CORPUS is not None and path == CORPUS) or path == FIXTURES or path.is_relative_to(FIXTURES):
        return path
    raise ValueError("Use Target, the approved test corpus, or a synthetic root under tests/fixtures")


def read_json(path: Path, default=None):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "r", encoding="utf-8") as stream:
            return json.load(stream)
    except FileNotFoundError:
        return default


def write_json(path: Path, value) -> None:
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".write-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=True, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)
