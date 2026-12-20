"""Fixed systemd launchers for the raw worker and the audit coordinator."""

from __future__ import annotations

import json
import subprocess
from contextlib import contextmanager
from pathlib import Path

from .config import BASE, PYTHON, TARGET, Paths, approved_root, task_budget

CONTROL = "/usr/bin/systemctl"
RUN = "/usr/bin/systemd-run"


def systemd_args(unit: str, properties: tuple[str, ...], *, pipe: bool) -> list[str]:
    args = [RUN, "--user", "--quiet", "--collect", "--unit", unit]
    if pipe:
        args += ["--pipe", "--wait"]
    # LogLevelMax keeps start/stop lines (which carry the command line) out of the journal; failures still log.
    common = ("NoNewPrivileges=yes", "UMask=0077", f"WorkingDirectory={BASE}",
              "LimitCORE=0", "PrivateMounts=yes", "RestrictNamespaces=yes", "LogLevelMax=warning")
    if not pipe:
        common += ("StandardOutput=null", "StandardError=null")
    return [*args, *(item for value in (*common, *properties) for item in ("--property", value))]


@contextmanager
def worker_process(action: str, root: Path, paths: Paths, unit: str, *, workers: int | None = None,
                   file_id: str | None = None, evidence: dict | None = None, fallback_config: Path | None = None,
                   tool_settings: dict | None = None, custom_patterns: Path | None = None):
    root = approved_root(root)
    arguments = [str(PYTHON), "-B", "-m", "auditor.worker", action, str(root), "--config", str(paths.config), "--reference", str(paths.reference)]
    if workers is not None:
        arguments += ["--workers", str(workers)]
    if file_id is not None:
        arguments += ["--file-id", file_id]
    if evidence is not None:
        arguments += ["--evidence", json.dumps(evidence, separators=(",", ":"))]
    if fallback_config is not None:
        arguments += ["--fallback-config", str(fallback_config)]
    if tool_settings is not None:
        arguments += ["--tool-settings", json.dumps(tool_settings, separators=(",", ":"))]
    if custom_patterns is not None:
        # Only the path travels on the command line; the values stay in the owner-only state file.
        arguments += ["--custom-patterns", str(custom_patterns)]
    properties = worker_properties(root, paths, workers)
    if action == "paths":
        properties += ("RuntimeMaxSec=15",)
    if action == "spotcheck":
        properties += (f"MemoryMax={1024 + paths.limits().worker_memory_mib}M", "RuntimeMaxSec=45")
    if action == "sample":
        properties += (f"MemoryMax={1024 + paths.limits().worker_memory_mib}M", "RuntimeMaxSec=75")
    if action == "contexts":
        properties += (f"MemoryMax={1024 + paths.limits().worker_memory_mib}M", "RuntimeMaxSec=600")
    args = systemd_args(unit, properties, pipe=True)
    with subprocess.Popen([*args, *arguments], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, encoding="utf-8") as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                stop(unit)
                process.terminate()


def worker_properties(root: Path, paths: Paths, workers: int | None = None) -> tuple[str, ...]:
    limits = paths.limits()
    # Memory and task limits follow the workers this unit actually starts; the limits.json value covers other callers.
    workers = workers or limits.workers
    memory = 1024 + workers * limits.worker_memory_mib
    return (
        "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX",
        "ProtectSystem=strict", "ProtectHome=read-only", f'ReadOnlyPaths="{approved_root(root)}"',
        "TemporaryFileSystem=/tmp:mode=0700,size=8G /var/tmp:ro", f"TasksMax={task_budget(workers)}", f"MemoryMax={memory}M",
        "SystemCallFilter=~@mount @reboot @swap @privileged",
    )


@contextmanager
def deep_process(root: Path, paths: Paths, unit: str, candidates: list[dict], seconds: int):
    """Offline deep-database unit: read-only input, private scratch, Docker socket, no network."""
    import secrets
    import shutil

    root = approved_root(root)
    scratch = paths.state / "scratch" / secrets.token_hex(8)
    scratch.mkdir(parents=True, mode=0o700)
    properties = (
        "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX", "ProtectSystem=strict", "ProtectHome=read-only",
        f'ReadOnlyPaths="{root}"', f"ReadWritePaths={scratch}", "TemporaryFileSystem=/tmp:mode=0700,size=256M",
        "TasksMax=256", "MemoryMax=8G", f"RuntimeMaxSec={seconds + 45}",
    )
    arguments = [str(PYTHON), "-B", "-m", "auditor.deepdb", str(root), "--config", str(paths.config),
                 "--scratch", str(scratch), "--candidates", json.dumps(candidates, separators=(",", ":")),
                 "--seconds", str(seconds)]
    args = systemd_args(unit, properties, pipe=True)
    try:
        with subprocess.Popen([*args, *arguments], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, encoding="utf-8") as process:
            try:
                yield process
            finally:
                if process.poll() is None:
                    stop(unit)
                    process.terminate()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def clear_input(root: Path, paths: Paths, unit: str) -> bool:
    root = approved_root(root)
    properties = tuple(item for item in worker_properties(root, paths) if not item.startswith("ReadOnlyPaths="))
    properties += (f'ReadWritePaths=-"{root}"', "RuntimeMaxSec=180")
    command = systemd_args(unit, properties, pipe=True)
    result = subprocess.run([*command, str(PYTHON), "-B", "-m", "auditor.reset", str(root)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            timeout=185, check=False)
    return result.returncode == 0


def stop(unit: str) -> None:
    subprocess.run([CONTROL, "--user", "stop", unit], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=15, check=False)


def protected_paths() -> list[Path]:
    """Extra folders the discovery sandbox hides, one absolute path per line in .private/protected-paths.txt."""
    try:
        lines = (BASE / ".private" / "protected-paths.txt").read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return []
    return [Path(line.strip()) for line in lines[:20]
            if line.strip().startswith("/") and not any(char in line for char in ' "\'\n')]


def discover_local_models(candidates: list[list], unit: str) -> list[dict]:
    properties = (
        f"TemporaryFileSystem={BASE}:ro,mode=0755",
        f"BindReadOnlyPaths={BASE}/auditor {BASE}/.venv",
        "InaccessiblePaths=" + " ".join(f"-{path}" for path in (TARGET, *protected_paths())), "ProtectHome=read-only", "ProtectSystem=strict",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "RuntimeMaxSec=25",
    )
    command = systemd_args(unit, properties, pipe=True)
    result = subprocess.run([*command, str(PYTHON), "-B", "-m", "auditor.discovery", json.dumps(candidates)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, timeout=28, check=True)
    return json.loads(result.stdout)["items"]


def launch_coordinator(args: list[str], unit: str, *, fixture_root: Path | None = None, pipe: bool = True) -> int:
    protected_path = f"-{TARGET}"
    if fixture_root is not None and fixture_root != TARGET and not approved_root(fixture_root).is_relative_to(TARGET):
        protected_path += f" {approved_root(fixture_root)}"
    read_only = [BASE / "auditor", BASE / ".venv"]
    writable = [BASE / "state", BASE / "Output", BASE / ".private"]
    if "--fixture-workspace" in args:
        workspace = approved_root(args[args.index("--fixture-workspace") + 1])
        if workspace == TARGET:
            raise ValueError("Invalid fixture workspace")
        read_only += [workspace / "config"]
        writable += [workspace / "state", workspace / "Output"]
    properties = (
        f"TemporaryFileSystem={BASE}:ro,mode=0755",
        "BindReadOnlyPaths=" + " ".join(str(path) for path in read_only) + f" -{BASE}/tools/reference",
        "BindPaths=" + " ".join(str(path) for path in writable),
        f"InaccessiblePaths={protected_path.replace(' ', ' -')}",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    )
    command = systemd_args(unit, properties, pipe=pipe)
    result = subprocess.run([*command, str(PYTHON), "-B", "-m", "auditor.cli", *args], check=False)
    return result.returncode
