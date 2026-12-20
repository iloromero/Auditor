"""Scan worker count: capped Auto default, Settings → Performance, and the sandbox limits that follow it."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from auditor import config, performance
from auditor.config import (AUTO_WORKER_CAP, MAX_WORKERS, Limits, Paths, auto_workers, cgroup_cpu_limit, descriptor_budget,
                            task_budget)
from auditor.isolation import worker_properties
from auditor.web import create_app
from test_engine import corpus  # noqa: F401  (fixture)
from test_web import ORIGIN, unlock


@pytest.mark.parametrize(("cpus", "expected"), [(1, 1), (2, 1), (8, 7), (17, 16), (32, 16), (224, 16), (384, 16)])
def test_auto_keeps_one_cpu_and_caps_large_servers(cpus, expected):
    assert auto_workers(cpus) == expected
    assert AUTO_WORKER_CAP <= MAX_WORKERS


def test_available_cpus_honors_container_quota(monkeypatch):
    monkeypatch.setattr(config.os, "sched_getaffinity", lambda _: set(range(256)))
    monkeypatch.setattr(config, "cgroup_cpu_limit", lambda: 6)
    assert config.available_cpus() == 6
    monkeypatch.setattr(config, "cgroup_cpu_limit", lambda: None)
    assert config.available_cpus() == 256


def test_cgroup_quota_uses_the_tightest_parent(tmp_path):
    membership = tmp_path / "cgroup"
    membership.write_text("0::/outer/inner\n")
    mount = tmp_path / "fs"
    (mount / "outer" / "inner").mkdir(parents=True)
    (mount / "cpu.max").write_text("max 100000\n")
    (mount / "outer" / "cpu.max").write_text("250000 100000\n")
    (mount / "outer" / "inner" / "cpu.max").write_text("max 100000\n")
    assert cgroup_cpu_limit(membership, mount) == 3
    (mount / "outer" / "cpu.max").write_text("max 100000\n")
    assert cgroup_cpu_limit(membership, mount) is None
    assert cgroup_cpu_limit(tmp_path / "missing", mount) is None


def settings_paths(tmp_path: Path, limits: dict | None = None) -> Paths:
    paths = Paths(state=tmp_path / "state", output=tmp_path / "output", config=tmp_path / "config")
    paths.config.mkdir()
    if limits is not None:
        (paths.config / "limits.json").write_text(json.dumps(limits))
    return paths


def test_scan_workers_precedence_and_ceiling(tmp_path):
    paths = settings_paths(tmp_path, {"workers": 200})
    assert performance.scan_workers(paths) == 200
    (paths.config / "limits.json").write_text(json.dumps({"workers": 1000}))
    # A limits.json value above the ceiling is held to it.
    assert performance.scan_workers(paths) == MAX_WORKERS
    performance.save_performance(paths, performance.PerformanceSettings(scan_workers=8))
    assert performance.scan_workers(paths) == 8
    assert performance.scan_workers(paths, 3) == 3
    assert performance.scan_workers(paths, 500) == MAX_WORKERS
    performance.save_performance(paths, performance.PerformanceSettings(scan_workers=0))
    view = performance.performance_view(paths)
    assert view.auto_workers == view.effective_workers == MAX_WORKERS


def test_auto_uses_the_capped_default(tmp_path):
    paths = settings_paths(tmp_path)
    assert performance.scan_workers(paths) == auto_workers()
    view = performance.performance_view(paths)
    assert view.scan_workers == 0 and view.max_workers == MAX_WORKERS and view.auto_cap == AUTO_WORKER_CAP


def test_scan_memory_limit_follows_the_workers_started(tmp_path):
    paths = settings_paths(tmp_path, {"workers": 4, "worker_memory_mib": 1000})
    root = config.FIXTURES
    assert "MemoryMax=5024M" in worker_properties(root, paths)
    assert "MemoryMax=3024M" in worker_properties(root, paths, 2)


def test_sandbox_limits_grow_with_the_worker_count(tmp_path):
    paths = settings_paths(tmp_path)
    root = config.FIXTURES
    assert "TasksMax=512" in worker_properties(root, paths, 1)
    assert "TasksMax=512" in worker_properties(root, paths, 24)
    assert f"TasksMax={128 + 16 * MAX_WORKERS}" in worker_properties(root, paths, MAX_WORKERS)
    assert task_budget(MAX_WORKERS) == 4224
    # Each forked worker inherits two pipes per pool worker (plus a few) and keeps its own 128 on top.
    for workers in (1, 32, 64, 256):
        assert descriptor_budget(128, workers) >= 128 + 2 * workers + 16


def _limit_after_initialize(workers, results):
    import resource

    from auditor import worker
    worker.initialize(-1, Limits(workers=workers), b"k" * 32, None, config.FIXTURES, None)
    results.put(resource.getrlimit(resource.RLIMIT_NOFILE))


def test_worker_open_file_limit_follows_the_pool_size():
    import multiprocessing

    context = multiprocessing.get_context("fork")
    results = context.Queue()
    for workers in (1, 200):
        child = context.Process(target=_limit_after_initialize, args=(workers, results))
        child.start()
        child.join(30)
        assert results.get(timeout=5) == (descriptor_budget(128, workers),) * 2


def test_performance_settings_endpoints(corpus):  # noqa: F811
    root, paths = corpus
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        assert client.get("/api/settings/performance").status_code == 401
        headers = unlock(client)
        current = client.get("/api/settings/performance").json()
        assert current["scan_workers"] == 0 and current["effective_workers"] == current["auto_workers"]
        assert current["cpus"] >= 1 and current["max_workers"] == MAX_WORKERS
        route = "/api/settings/performance"
        assert client.put(route, headers=ORIGIN, json={"scan_workers": 4}).status_code == 403
        assert client.put(route, headers=headers, json={"scan_workers": MAX_WORKERS + 1}).status_code == 422
        assert client.put(route, headers=headers, json={"scan_workers": MAX_WORKERS}).json()["effective_workers"] == MAX_WORKERS
        assert client.put(route, headers=headers, json={"scan_workers": -1}).status_code == 422
        assert client.put(route, headers=headers, json={"scan_workers": "4"}).status_code == 422
        saved = client.put(route, headers=headers, json={"scan_workers": 4})
        assert saved.status_code == 200 and saved.json()["effective_workers"] == 4
        assert client.get(route).json()["scan_workers"] == 4
        assert performance.scan_workers(paths) == 4
