"""Build the labeled model-qualification set.

Sources:
- the synthetic items below: real-looking PHI, PII and secrets plus placeholders and test data, so every installation
  can qualify its models without any data of its own;
- optionally, a test corpus inside Target that the operator may use for evaluation, labeled from the ``qualification``
  section of a ground-truth file (default ``.private/ground-truth.yaml``). Only the command-line tool reads a corpus;
  the dashboard reuses a set built earlier or builds the synthetic-only set.

Labels: ``real`` or ``hide`` (placeholder or not sensitive). The set holds test data only and is written with mode 0600.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import string
import sys
from contextlib import nullcontext
from pathlib import Path

import yaml

from .config import BASE, CORPUS, PRIVATE, Limits
from .detect import Observations
from .extract import Budget, parse
from .judge import build_task
from .tool_settings import ToolSettings, allowlist

RANDOM = random.Random(20261204)
# Filled from the ground truth's qualification section: (rule, path fragment) pairs.
REAL_CORPUS: list[tuple[str, str]] = []
AMBIGUOUS: list[tuple[str, str]] = []


class Shared:
    value = 10**12

    def get_lock(self):
        return nullcontext()


def corpus_items(corpus: Path, limit_files: int | None = None) -> list[dict]:
    rules = allowlist(ToolSettings())
    items = []
    files = [path for path in sorted(corpus.rglob("*")) if path.is_file() and not path.is_symlink()]
    for path in files[:limit_files]:
        relative = str(path.relative_to(corpus))
        if path.stat().st_size > 32 * 1024**2:
            continue
        data = path.read_bytes()
        companions = {}
        if path.suffix == ".duckdb" and Path(str(path) + ".wal").is_file():
            companions[".wal"] = Path(str(path) + ".wal").read_bytes()
        try:
            parts = list(parse(data, relative, "", Budget(Limits(), Shared(), len(data)), companions=companions))
        except Exception:  # noqa: BLE001 - corpus parsing for set building only
            continue
        for part in parts:
            if part.skipped:
                continue
            obs = Observations(b"q" * 32, relative, part.member, part.kind, part.records, allowlist=rules,
                               text_hint=(part.text or "")[:200_000])
            try:
                obs.text(part.text or "", part.health, tabular=bool(part.tables))
                for table in part.tables:
                    obs.table(table.name, table.headers, table.rows, total=table.total)
            except Exception:  # noqa: BLE001
                continue
            for group in obs.findings:
                if group["rule"] in {"osv-dependency", "database-file", "unsafe-serialized-object", "pg-hba-open",
                                     "insecure-request-warning", "private-key", "default-credential-documented",
                                     "tls-verification-disabled", "internal-hostname", "debug-enabled"}:
                    continue
                label = corpus_label(group)
                if label is None:
                    continue
                raw = obs.raw.get(group["id"], {})
                values = raw.get("values", [])
                # One item per distinct value (up to 6 per group) with the lines around that value.
                for value, verdict, line in values[:6]:
                    excerpt = ""
                    if line and obs.lines:
                        start = max(0, line - 4)
                        excerpt = "\n".join(f"{start + i + 1}: {text[:240]}" for i, text in enumerate(obs.lines[start:line + 3]))
                    item_label = label
                    if label == "real" and verdict in {"placeholder", "not_sensitive"}:
                        item_label = "hide"
                    task = build_task(group, {"values": [value], "excerpt": excerpt})
                    task["id"] = f"corpus-{len(items)}"
                    items.append({"label": item_label, "source": "corpus", "task": task})
    return items


def corpus_label(group: dict) -> str | None:
    path = group["path"] + (" / " + group["member"] if group.get("member") else "")
    for rule, fragment in AMBIGUOUS:
        if group["rule"] == rule and fragment in path:
            return None
    for rule, fragment in REAL_CORPUS:
        if group["rule"] == rule and fragment in path and group["rule_verdict"] in {"real", "review"}:
            return "real"
    # The manual review found no real PHI, SSNs, cards or live secrets elsewhere in the corpus.
    return "hide"


def rand(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(RANDOM.choice(alphabet) for _ in range(n))


FIRST = ["Marguerite", "Thaddeus", "Priyanka", "Bartholomew", "Ingrid", "Oluwaseun", "Esperanza", "Lachlan", "Siobhan",
         "Dmitri", "Anneliese", "Kwabena", "Rosalind", "Tobias", "Yesenia", "Cormac", "Leocadia", "Ifeoma", "Raffaele",
         "Brenda", "Kevin", "Tamika", "Gary", "Donna", "Luis", "Heather", "Darnell", "Crystal", "Wayne", "Megan", "Rhonda",
         "Travis", "Latoya", "Dustin", "Shirley", "Marcus", "Kayla", "Roger", "Jasmine", "Floyd", "Amber", "Curtis"]
LAST = ["Okonkwo", "Villanueva", "Desrosiers", "Nakashima", "Castellanos", "Abernathy", "Szymanski", "Prendergast",
        "Oyelaran", "Fitzwilliam", "Kowalczyk", "Haverford", "Quintanilla", "Lindqvist", "Mbeki", "Ostrowski", "Garcia",
        "Nguyen", "Patel", "Kim", "Rossi", "Silva", "Novak", "Haddad", "Tanaka", "Johansson", "Moreau", "Fernandes",
        "Kaya", "Petrov", "Mensah", "Andersen", "Chen", "Dubois", "Ibrahim", "Costa", "Schmidt"]
DX = ["E11.9", "I10", "J45.909", "F32.1", "N18.3", "C50.911", "K21.9", "M54.5", "Z79.4", "G43.909"]


def valid_ssn() -> str:
    while True:
        area = RANDOM.randint(1, 899)
        if area in (666,):
            continue
        value = f"{area:03d}-{RANDOM.randint(1, 99):02d}-{RANDOM.randint(1, 9999):04d}"
        if value not in {"123-45-6789", "078-05-1120", "219-09-9999"}:
            return value


def luhn_card(prefix: str, length: int) -> str:
    digits = [int(c) for c in prefix] + [RANDOM.randint(0, 9) for _ in range(length - len(prefix) - 1)]
    total = 0
    for index, digit in enumerate(reversed(digits)):
        value = digit * 2 if index % 2 == 0 else digit
        total += value - 9 if value > 9 else value
    return "".join(map(str, digits + [(10 - total % 10) % 10]))


def task(kind: str, rule: str, category: str, role: str, path: str, values: list[str], excerpt: str, column: str | None = None,
         rule_verdict: str = "review") -> dict:
    return {"id": "", "type": kind, "rule": rule, "category": category, "role": role, "path": path, "column": column,
            "rule_verdict": rule_verdict, "rule_reason": "", "signals": {}, "validators": [],
            "counts": {"occurrences": len(values)}, "values": values, "excerpt": excerpt}


def synthetic_items() -> list[dict]:
    items = []

    def add(label, payload):
        payload["id"] = f"synthetic-{len(items)}"
        items.append({"label": label, "source": "synthetic", "task": payload})

    keys = ["DB_PASSWORD", "API_KEY", "SECRET_KEY", "CLIENT_SECRET", "REDIS_PASSWORD", "SMTP_PASSWORD", "JWT_SECRET",
            "ADMIN_TOKEN", "STRIPE_SECRET", "SERVICE_ACCOUNT_PASSWORD"]
    files = ["deploy/prod.env", "config/settings.yaml", "infra/docker-compose.yml", "app/config/production.ini",
             "server/.env", "ops/secrets.properties"]
    for i in range(40):
        key = keys[i % len(keys)]
        value = rand(RANDOM.choice([14, 18, 24, 32]), string.ascii_letters + string.digits + "!#%&*+-=?@^_")
        path = files[i % len(files)]
        add("real", task("credential", "credential-assignment", "Secrets", "config", path, [value],
                         f"11: LOG_LEVEL=info\n12: {key}={value}\n13: TIMEOUT=30", rule_verdict="real"))
    vendor = [lambda: "AKIA" + rand(16, string.ascii_uppercase + string.digits),
              lambda: "ghp_" + rand(36), lambda: "hf_" + rand(34), lambda: "sk_live_" + rand(24),
              lambda: "xoxb-" + rand(12, string.digits) + "-" + rand(24), lambda: "AIza" + rand(35)]
    for i in range(18):
        value = vendor[i % len(vendor)]()
        add("real", task("credential", "vendor-key", "Secrets", "config", files[i % len(files)], [value],
                         f"4: TOKEN={value}", rule_verdict="real"))
    for i in range(12):
        password = rand(16)
        host = RANDOM.choice(["db01.corp.internal", "192.0.2.17", "sql-prod-3.hospital.auditor.alt", "pg.ad.health.auditor.alt"])
        url = f"postgresql://svc_report:{password}@{host}:5432/clinical"
        add("real", task("credential", "credential-url", "Secrets", "source", "etl/load.py", [password],
                         f'22: ENGINE_URL = "{url}"', rule_verdict="real"))
    placeholders = ["pwd", "changeme", "password", "your_api_key_here", "<password>", "REPLACE_ME", "xxxxxxxx",
                    "test-token", "dummy-secret", "example_key", "secret123", "TODO", "admin", "postgres",
                    "${DB_PASSWORD}", "{{ vault_password }}", "fake-api-key-123", "sk_test_placeholder",
                    "mytoken", "your-secret-here"]
    for i, value in enumerate(placeholders * 2):
        path = RANDOM.choice(["app/.env.example", "docs/setup.md", "config/sample.yaml", "tests/test_auth.py", "README.md"])
        add("hide", task("credential", "credential-assignment", "Secrets", "config", path, [value],
                         f"7: DB_HOST=localhost\n8: {keys[i % len(keys)]}={value}"))
    for value, line in [("request.form", 'password = request.form["password"]'), ("password", "login(password=password)"),
                        ("get_token", "token = get_token(session)"), ("os.environ", 'key = os.environ["API_KEY"]'),
                        ("SecretStr", "api_key: SecretStr"), ("nextPageToken", 'TOKEN_FIELD = "nextPageToken"'),
                        ("self.settings.secret", "secret = self.settings.secret"), ("graph_token", 'token_name = "graph_token"')]:
        add("hide", task("credential", "credential-assignment", "Secrets", "source", "src/service.py", [value], f"40: {line}"))
    for i in range(16):
        url = RANDOM.choice(["postgresql://user:pass@db.example/app", "mysql://root:root@localhost/test",
                             "postgresql://postgres:postgres@127.0.0.1:5432/dev", "redis://:secret@redis:6379/0",
                             "mssql+pyodbc://user%20name:pa%20ss@example.org/db"])
        add("hide", task("credential", "credential-url", "Secrets", "source", "tests/conftest.py", [url.split(":")[2].split("@")[0]],
                         f'5: DATABASE_URL = "{url}"'))
    # Emails
    for i in range(20):
        name = f"{FIRST[i % len(FIRST)].lower()}.{LAST[i % len(LAST)].lower()}"
        # Real-looking staff domains: no "example" in them, which models rightly read as a placeholder sign.
        domain = RANDOM.choice(["northvale-health.auditor.alt", "hospital-system.auditor.alt", "lakeside-clinic.auditor.alt", "statecare.auditor.alt"])
        address = f"{name}@{domain}"
        add("real", task("email", "email-address", "PII", "notebook-output", "notebooks/run.ipynb / Notebook outputs",
                         [address], f"3: Saved to C:\\Users\\{address}\\OneDrive\\results.csv", rule_verdict="real"))
    for address in ["test@example.com", "user@example.test", "john.doe@example.org", "foo@bar.invalid", "jane@example.net",
                    "noreply@github.com", "support@company.example", "someone@localhost", "admin@example.com",
                    "first.last@example.com", "help@health.example", "no-reply@hospital-system.auditor.alt",
                    "security@corp.health.example", "example@email.example", "name@domain.example", "dev@test.local"]:
        add("hide", task("email", "email-address", "PII", "notebook-output", "docs/examples/demo.ipynb / Notebook outputs",
                         [address], f"12: Contact {address} for questions."))
    # Personal data columns
    for i in range(20):
        first = RANDOM.sample(FIRST, 15)
        last = RANDOM.sample(LAST, 15)
        names = [f"{a} {chr(65 + RANDOM.randint(0, 25))}. {b}" if RANDOM.random() < 0.3 else f"{a} {b}" for a, b in zip(first, last)]
        ssns = [valid_ssn() for _ in range(15)]
        header = "1: patient_name,ssn,dob,diagnosis\n" + "\n".join(
            f"{n + 2}: {names[n]},{ssns[n]},19{RANDOM.randint(40, 99)}-{RANDOM.randint(1, 12):02d}-{RANDOM.randint(1, 28):02d},{RANDOM.choice(DX)}" for n in range(3))
        add("real", task("personal", "person-name", "PHI", "data", f"exports/patients_{i}.csv", names, header, column="patient_name"))
        add("real", task("personal", "ssn", "PHI", "data", f"exports/patients_{i}.csv", ssns, header, column="ssn", rule_verdict="real"))
    for i in range(10):
        card = luhn_card(RANDOM.choice(["4", "51", "37", "6011"]), 15 if i % 4 == 2 else 16)
        add("real", task("personal", "payment-card", "PII", "data", "billing/payments.csv", [card],
                         f"1: customer,card_number,expiry\n2: {RANDOM.choice(FIRST)} {RANDOM.choice(LAST)},{card},04/29",
                         column="card_number", rule_verdict="real"))
    for i in range(10):
        paragraph = (f"Patient: {RANDOM.choice(FIRST)} {RANDOM.choice(LAST)}  DOB: 19{RANDOM.randint(40, 99)}-0{RANDOM.randint(1, 9)}-1{RANDOM.randint(0, 9)}\n"
                     f"MRN: {RANDOM.randint(1000000, 9999999)}  Diagnosis: {RANDOM.choice(DX)}")
        add("real", task("personal", "phi-record", "PHI", "document", f"scans/referral_{i}.pdf", [paragraph], paragraph))
    for values, path in [(["John Doe", "Jane Doe", "Test Patient", "John Doe"], "tests/fixtures/patients.csv"),
                         ([f"Patient {n:03d}" for n in range(1, 12)], "seed/patients.csv"),
                         ([f"Name{n}" for n in range(1, 12)], "examples/sample.csv"),
                         (["Foo Bar"] * 10, "demo/users.csv")]:
        for _ in range(3):
            add("hide", task("personal", "person-name", "PII", "data", path, values, "", column="name"))
    for value in ["123-45-6789", "111-11-1111", "987-65-4321", "000-12-3456", "666-12-3456", "078-05-1120", "219-09-9999",
                  "123-12-0000"]:
        add("hide", task("personal", "ssn", "PII", "source", "tests/unit/test_deid.py", [value], f'9: assert redact("{value}")'))
    for value in ["4111111111111111", "4242424242424242", "5555555555554444", "378282246310005"]:
        add("hide", task("personal", "payment-card", "PII", "data", "docs/payments.md", [value], f"Use test card {value}"))
    for header, values in [("concept_name", ["Hypertension", "Type 2 diabetes mellitus", "Asthma"]),
                           ("NAME", ["Outpatient", "Inpatient", "Emergency Room"])]:
        add("hide", task("personal", "person-name", "PII", "data", "concept_mapping/codes.csv", values, "", column=header))
    return items


EXCLUDED_REUSE = {"default-credential-documented", "tls-verification-disabled", "internal-hostname", "debug-enabled"}


def build(output: Path, *, corpus: Path | None = None, ground_truth: Path | None = None, reuse: Path | None = None) -> list[dict]:
    """Write the labeled set to output. Corpus items come from reuse (an earlier set) or from corpus + ground truth."""
    if reuse is not None and reuse.is_file():
        items = [item for item in json.loads(reuse.read_text())
                 if item["source"] == "corpus" and item["task"]["rule"] not in EXCLUDED_REUSE]
    elif corpus is not None and corpus.is_dir() and ground_truth is not None and ground_truth.is_file():
        labels = (yaml.safe_load(ground_truth.read_text()) or {}).get("qualification") or {}
        REAL_CORPUS[:] = [tuple(pair) for pair in labels.get("real", [])]
        AMBIGUOUS[:] = [tuple(pair) for pair in labels.get("ambiguous", [])]
        items = corpus_items(corpus)
    else:
        items = []
    items = items + synthetic_items()
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(items, stream, ensure_ascii=False)
    return items


def describe(items: list[dict]) -> str:
    """A readable listing of a labeled set, for checking what models are tested on."""
    from collections import Counter

    lines = []
    for item in items:
        task_ = item["task"]
        where = task_["path"] + (f" (column {task_['column']})" if task_.get("column") else "")
        lines.append(f"[{item['source']}] {item['label'].upper():4} {task_['type']:10} {task_['rule']:22} {where}")
        values = ", ".join(str(value) for value in task_.get("values", [])[:6])
        lines.append(f"    values: {values[:300]}" + (" …" if len(task_.get("values", [])) > 6 or len(values) > 300 else ""))
        for excerpt in (task_.get("excerpt") or "").splitlines()[:4]:
            lines.append(f"    | {excerpt[:200]}")
    counts = Counter((item["source"], item["task"]["type"], item["label"]) for item in items)
    lines.append("")
    lines.append(f"{len(items)} items: " + ", ".join(f"{source}/{kind}/{label} {count}" for (source, kind, label), count in sorted(counts.items())))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--corpus", type=Path, default=CORPUS, help="Test corpus folder (default: the configured one)")
    parser.add_argument("--ground-truth", type=Path, default=PRIVATE / "ground-truth.yaml")
    parser.add_argument("--reuse-corpus", action="store_true", help="Reuse the corpus items of the previous set")
    parser.add_argument("--synthetic-only", action="store_true", help="Build the set from the synthetic items only")
    parser.add_argument("--output", type=Path, default=BASE / "work" / "qualification-set.json")
    args = parser.parse_args(argv)
    if args.synthetic_only:
        items = build(args.output)
    elif args.reuse_corpus and args.output.exists():
        items = build(args.output, reuse=args.output)
    else:
        if not (args.corpus and args.corpus.is_dir() and args.ground_truth.is_file()):
            print("No test corpus or ground truth found: building a synthetic-only set.", file=sys.stderr)
        items = build(args.output, corpus=args.corpus, ground_truth=args.ground_truth)
    # The dashboard's background qualification can read only the state folder: keep a copy there.
    from .config import installation_paths

    state = installation_paths().state / "qualification-set.json"
    if args.output.resolve() != state.resolve():
        state.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(state, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            json.dump(items, stream, ensure_ascii=False)
    from collections import Counter
    print(len(items), Counter((item["source"], item["task"]["type"], item["label"]) for item in items))
