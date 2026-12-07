import json
import os
import subprocess
import tempfile
from pathlib import Path

import pytest

from auditor.config import BASE, FIXTURES, PYTHON, Paths
from auditor.isolation import systemd_args, worker_properties
from auditor.jobs import Busy, locked, new_id
from auditor.reference import ECOSYSTEMS, refresh

PROBE = """
import json, os, socket, sys
from pathlib import Path
from auditor.inventory import open_root
root = Path(sys.argv[1])
try:
    descriptor = open_root(root)
except OSError:
    readable = False
else:
    readable = True
    os.close(descriptor)
try:
    descriptor = os.open(root / "synthetic-probe", os.O_RDWR | os.O_NOFOLLOW)
except OSError:
    writeable = False
else:
    writeable = True
    os.close(descriptor)
families = []
for family in (socket.AF_INET, socket.AF_INET6, socket.AF_PACKET):
    try:
        with socket.socket(family):
            families.append(int(family))
    except OSError:
        pass
print(json.dumps({"readable": readable, "writeable": writeable, "families": families}))
"""


def probe(root: Path, properties: tuple[str, ...]) -> dict:
    result = subprocess.run([*systemd_args("auditor-test-" + new_id(), properties, pipe=True),
                             str(PYTHON), "-B", "-c", PROBE, str(root)], capture_output=True,
                            text=True, check=True, timeout=10)
    return json.loads(result.stdout)


def test_readonly_and_web_inaccessible():
    with tempfile.TemporaryDirectory(prefix="isolated-test-", dir=FIXTURES) as temporary:
        root = Path(temporary)
        path = root / "synthetic-probe"
        path.write_text("fixture only")
        properties = worker_properties(root, Paths())
        assert probe(root, properties) == {"readable": True, "writeable": False, "families": []}
        assert probe(root, (f"InaccessiblePaths={root}", "RestrictAddressFamilies=AF_UNIX")) == {
            "readable": False, "writeable": False, "families": [],
        }
        assert path.read_text() == "fixture only"


def test_data_refresh_refuses_to_run_during_an_audit():
    with tempfile.TemporaryDirectory(prefix="refresh-test-", dir=FIXTURES) as temporary:
        root = Path(temporary)
        paths = Paths(root / "state", root / "output", root / "private", root / "reference")
        paths.prepare()
        with locked(paths):
            with pytest.raises(Busy):
                refresh(paths, list(ECOSYSTEMS))


def test_worker_process_death_retries_once():
    source = """
import os, sys
from pathlib import Path
from auditor import worker
from auditor.config import Limits
from auditor.inventory import open_root
original = worker.inspect_chunk
attempts = worker.SharedExpansion(0)
def kill_once(entries):
    with attempts.get_lock():
        attempts.value += 1
        first = attempts.value == 1
    if first:
        os._exit(71)
    return original(entries)
worker.inspect_chunk = kill_once
root = open_root(Path(sys.argv[1]))
worker.scan(root, Limits(workers=1, parser_seconds=1, use_presidio=False,
                        use_gitleaks=False, use_detect_secrets=False), b'0' * 32, Path(sys.argv[1]))
assert attempts.value == 2
"""
    with tempfile.TemporaryDirectory(prefix="worker-retry-", dir=FIXTURES) as temporary:
        root = Path(temporary)
        (root / "example.env").write_text("api_key=WorkerRetryFixtureOnly\n")
        hosted = systemd_args("auditor-test-" + new_id(), worker_properties(root, Paths()), pipe=True)
        result = subprocess.run([*hosted, str(PYTHON), "-B", "-c", source, str(root)], check=True,
                                text=True, capture_output=True, timeout=25)
        messages = [json.loads(line) for line in result.stdout.splitlines()]
        results = [row for row in messages if row["type"] == "item"]
        assert len(results) == 1
        assert results[0]["coverage"]["status"] == "inspected"
        assert sum(item["rule"] == "credential-assignment" for item in results[0]["findings"]) == 1


def test_input_substitution_is_reported():
    from auditor.inventory import open_root, inventory, read_entry

    with tempfile.TemporaryDirectory(prefix="mutation-", dir=FIXTURES) as temporary:
        root = Path(temporary)
        input_path = root / "source.txt"
        input_path.write_text("Original fixture")
        descriptor = open_root(root)
        try:
            original, _ = inventory(descriptor, 100)
            input_path.unlink()
            input_path.write_text("Replacement fixture")
            with pytest.raises(OSError):
                read_entry(descriptor, original["source.txt"], 100)
        finally:
            os.close(descriptor)


def test_reset_refuses_a_nested_mount_before_deleting_inputs():
    with tempfile.TemporaryDirectory(prefix="reset-mount-", dir=FIXTURES) as temporary:
        base = Path(temporary)
        root = base / "input"
        outside = base / "outside"
        (root / "mounted").mkdir(parents=True)
        outside.mkdir()
        (root / "keep-on-rejection.txt").write_text("fixture")
        (outside / "untouched.txt").write_text("fixture")
        properties = tuple(value for value in worker_properties(root, Paths()) if not value.startswith("ReadOnlyPaths="))
        properties += (f"ReadWritePaths={root}", f"BindPaths={outside}:{root / 'mounted'}")
        command = systemd_args("auditor-test-" + new_id(), properties, pipe=True)
        result = subprocess.run([*command, str(PYTHON), "-B", "-m", "auditor.reset", str(root)],
                                capture_output=True, timeout=15, check=False)
        assert result.returncode == 2
        assert (root / "keep-on-rejection.txt").is_file()
        assert (outside / "untouched.txt").is_file()
