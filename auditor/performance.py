"""Scan worker setting: Auto (capped) or a fixed count, saved for new audits."""

from __future__ import annotations

import os

from .config import AUTO_WORKER_CAP, MAX_WORKERS, Paths, available_cpus, read_json, write_json
from .schemas import PerformanceSettings, PerformanceView

PERFORMANCE_FILE = "performance-settings.json"


def saved_performance(paths: Paths) -> PerformanceSettings:
    return PerformanceSettings.model_validate(read_json(paths.state / PERFORMANCE_FILE, {}))


def save_performance(paths: Paths, settings: PerformanceSettings) -> None:
    paths.prepare()
    write_json(paths.state / PERFORMANCE_FILE, settings.model_dump())


def auto_count(paths: Paths) -> int:
    """What Auto uses: the capped default, or `workers` from limits.json when an operator set one there."""
    return max(1, min(paths.limits().workers, MAX_WORKERS))


def scan_workers(paths: Paths, requested: int | None = None) -> int:
    """Workers for one scan: an explicit request (command line), else the saved setting, else Auto."""
    count = requested or saved_performance(paths).scan_workers or auto_count(paths)
    return max(1, min(count, MAX_WORKERS))


def physical_memory_mib() -> int | None:
    try:
        return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // 1024**2
    except (OSError, ValueError):
        return None


def performance_view(paths: Paths, settings: PerformanceSettings | None = None) -> PerformanceView:
    settings = settings or saved_performance(paths)
    auto = auto_count(paths)
    return PerformanceView(scan_workers=settings.scan_workers, cpus=available_cpus(), auto_workers=auto,
                           auto_cap=AUTO_WORKER_CAP, max_workers=MAX_WORKERS,
                           effective_workers=settings.scan_workers or auto,
                           worker_memory_mib=paths.limits().worker_memory_mib, memory_mib=physical_memory_mib())
