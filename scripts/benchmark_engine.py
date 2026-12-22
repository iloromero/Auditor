"""Compare parser work on generated many-file and nested-archive fixtures."""

import io
import sys
import tempfile
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor.config import BASE, FIXTURES, Paths
from auditor.jobs import new_id, scan
from auditor.config import write_json


def populate(root: Path, kind: str) -> None:
    root.mkdir()
    if kind == "many-small":
        for index in range(450):
            (root / f"config-{index}.txt").write_text(
                f"DEBUG=True\napi_key=synthetic-bench-token-{index:05d}-example\nemail=person@example.com\n")
        return
    for index in range(8):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as inner:
            for part in range(6):
                lines = [f"Record fixture-{index:02d}-{part:02d}-{i:06d} checksum {i * 29038:011d}"
                         for i in range(9500)]
                inner.writestr(f"fixture-{part}.txt", "\n".join(lines))
            inner.writestr("example.env", "password=AuditorSyntheticBenchmarkOnly\nDEBUG=True")
        with zipfile.ZipFile(root / f"archive-{index}.zip", "w") as outer:
            outer.writestr("data.zip", buffer.getvalue())


def main() -> None:
    results = []
    with tempfile.TemporaryDirectory(prefix="bench-", dir=FIXTURES) as temporary:
        directory = Path(temporary)
        paths = Paths(directory / "state", directory / "Output", directory / "private", directory / "references")
        paths.prepare()
        for name in ("many-small", "nested-archive"):
            root = directory / name
            populate(root, name)
            for workers in (1, 4, 8, 16):
                started = time.monotonic()
                job = scan(paths, root, new_id(), workers, offline=True)
                runtime = time.monotonic() - started
                row = {
                    "fixture": name, "workers": workers, "seconds": round(runtime, 3),
                    "input_items": job["total_items"], "input_bytes": job["total_bytes"],
                    "items_per_second": round(job["total_items"] / runtime, 2),
                    "bytes_per_second": round(job["total_bytes"] / runtime),
                    "peak_worker_bytes": job.get("peak_worker_bytes"),
                    "seconds_to_first_high": round(job.get("first_high_seconds", 0), 3),
                    "findings": len(job["findings"]), "coverage": len(job["coverage"]), "errors": job["errors"],
                }
                results.append(row)
                write_json(BASE / "work" / "engine-benchmark.json", results)
                print(row, flush=True)


if __name__ == "__main__":
    main()
