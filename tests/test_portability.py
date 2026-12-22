"""Synthetic installation and history checks without modifying the user's systemd session."""

import os
import shutil
import subprocess
import sys

import pytest

from auditor import config, jobs


def test_operator_home_and_local_time(tmp_path):
    env = {**os.environ, "HOME": str(tmp_path), "TZ": "UTC0"}
    subprocess.run([sys.executable, "-c", """
from pathlib import Path
from auditor.config import OPERATOR_CONFIG
from auditor.jobs import timestamp
assert OPERATOR_CONFIG == Path.home() / ".config" / "auditor"
assert timestamp().endswith("+00:00")
"""], cwd=config.BASE, env=env, check=True)


def test_history_orders_instants_across_offsets(tmp_path):
    paths = config.Paths(tmp_path / "state", tmp_path / "out", tmp_path / "private")
    paths.prepare()
    for started in ("2026-05-01T09:10:00+02:00", "2026-05-01T08:30:00+00:00"):
        identity = jobs.new_id()
        config.write_json(paths.job(identity), {"id": identity, "started": started})
    assert jobs.list_jobs(paths)[0]["started"] == "2026-05-01T08:30:00+00:00"


def test_no_cpu_affinity_or_cpu_count(monkeypatch):
    monkeypatch.delattr(os, "sched_getaffinity", raising=False)
    monkeypatch.setattr(os, "cpu_count", lambda: None)
    assert config.available_cpus() == 1


@pytest.mark.parametrize("options, address", [
    ([], "127.0.0.1:8113"),
    (["--listen", "0.0.0.0", "--port", "8443"], "0.0.0.0:8443"),
])
def test_installer_listener(tmp_path, options, address):
    for directory in ("scripts", "systemd"):
        shutil.copytree(config.BASE / directory, tmp_path / directory)
    # Replace external actions in this disposable checkout.
    for name in (".venv/bin/python", "tools/bin/gitleaks", "scripts/check_dependencies.sh", "bin/systemctl"):
        tool = tmp_path / name
        tool.parent.mkdir(exist_ok=True, parents=True)
        tool.write_text('#!/bin/sh\necho "$@" >> "$HOME/calls"\n')
        tool.chmod(0o700)
    env = {**os.environ, "HOME": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path / "config"),
           "PATH": f"{tmp_path}/bin:{os.environ['PATH']}"}
    result = subprocess.run([tmp_path / "scripts/install.sh", *options], env=env,
                            check=True, capture_output=True, text=True)
    units = tmp_path / "config/systemd/user"
    assert f"ListenStream={address}\n" in (units / "auditor-web.socket").read_text()
    assert "restart auditor-web.socket auditor-web.service" in (tmp_path / "calls").read_text()
    if not options:
        assert f"https://{address}/" in result.stdout


@pytest.mark.parametrize("flag, value", [
    ("--listen", "256.0.0.1"), ("--port", "65536"), ("--https-url", "http://example.test"),
])
def test_invalid_options_stop_before_installation(tmp_path, flag, value):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    installer = shutil.copy(config.BASE / "scripts/install.sh", scripts)
    result = subprocess.run([installer, flag, value], capture_output=True)
    assert result.returncode == 2
    assert not (tmp_path / ".venv").exists()
