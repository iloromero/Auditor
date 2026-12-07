"""Build the labeled model-qualification set; see auditor/qualification_set.py.

    .venv/bin/python scripts/qualification_set.py [--corpus PATH] [--ground-truth FILE] [--reuse-corpus] [--synthetic-only]

Writes work/qualification-set.json and a copy in state/ for the dashboard's Run qualification.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor.qualification_set import main  # noqa: E402

if __name__ == "__main__":
    main()
