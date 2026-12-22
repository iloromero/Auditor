"""Qualify the primary model and enabled helpers per task type on the labeled set; see auditor/qualify.py.

    .venv/bin/python scripts/qualify_models.py [--models "Primary,Helper 1"] [--cap 170] [--only credential,email]

Reads work/qualification-set.json (build it with scripts/qualification_set.py), or the copy in state/. Results go to
work/qualification-v2.json and state/qualification-v2.json, which Settings → Model qualification shows.
The dashboard's Run qualification button does the same in the background.
"""

import argparse
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from auditor.config import installation_paths  # noqa: E402
from auditor.qualify import RESULT_FILE, SET_FILE, run  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--models", default="", help="Comma-separated slots to qualify (default: primary and enabled helpers).")
    parser.add_argument("--cap", type=int, default=170)
    parser.add_argument("--only", default="", help="Comma-separated task types to re-run; other results are kept.")
    args = parser.parse_args()
    paths = installation_paths()
    source = next((path for path in (BASE / "work" / SET_FILE, paths.state / SET_FILE) if path.is_file()), None)
    if source is None:
        raise SystemExit("No labeled set found: run scripts/qualification_set.py first.")
    report = run(paths, json.loads(source.read_text()), [BASE / "work" / RESULT_FILE, paths.state / RESULT_FILE],
                 models=[name for name in args.models.split(",") if name] or None, cap=args.cap,
                 only={item for item in args.only.split(",") if item})
    for name, result in report["models"].items():
        print(name, json.dumps({k: v for k, v in result.items() if k in {"overall", "task_types", "error"}}, indent=1))


if __name__ == "__main__":
    main()
