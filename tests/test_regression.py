"""Acceptance checks 10.2 and 10.3 (synthetic inputs only)."""

import random
import shutil
import sqlite3
import tempfile
from pathlib import Path

import pytest

from auditor.config import BASE, FIXTURES, Paths
from auditor.jobs import new_id, scan

VISIBLE = {"real", "review"}
DEEP = BASE / "tests" / "fixtures" / "deepdb"


def audit(files: dict[str, str | bytes]):
    temporary = tempfile.TemporaryDirectory(prefix="regression-", dir=FIXTURES)
    work = Path(temporary.name)
    root = work / "inputs"
    root.mkdir()
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    paths = Paths(work / "state", work / "Output", work / "config", work / "reference")
    job = scan(paths, root, new_id(), 2, offline=True)
    return job, temporary


NEVER_VISIBLE = {
    "notes/ssn.txt": "SSN: 123-45-6789\nSSN: 111-11-1111\nSocial security number 987-65-4321\n",
    "app/creds.txt": "login user:pwd for the demo\n",
    "app/config.py": 'DATABASE_URL = "postgresql://user:pass@db.example/app"\n'
                     'password = request.form["password"]\nlogin(password=password)\nkey = os.environ["API_KEY"]\n',
    "app/.env": "DB_PASSWORD=pwd\nAPI_KEY=#TODO\n",
    "keys/template.pem": "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
    "app/aws.env": "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
    "billing/payments.csv": "customer,card_number\nDemo,4111111111111111\n",
    "logs/run.log": "contact support@example.com or call 555-0100\n",
    "vocab/concepts.csv": "concept_id,concept_code,concept_name,NAME\n" + "\n".join(
        f"{4000000 + i},{4532015112830366 + i * 97},Condition {i},Category {i % 7}" for i in range(400)),
    "docs/guideline.txt": ("The patient should be assessed for hypertension. Each patient receives counseling. "
                           "Diagnosis is confirmed by repeated measurement. Medication adherence improves outcomes.\n") * 300,
}


def test_placeholders_and_references_are_never_real_or_review():
    job, temporary = audit(NEVER_VISIBLE)
    with temporary:
        visible = [(item["path"], item["rule"], item["verdict"]) for item in job["findings"]
                   if item["verdict"] in VISIBLE and item["category"] != "Security"]
        assert visible == []
        security = [(item["path"], item["rule"]) for item in job["findings"]
                    if item["verdict"] in VISIBLE and item["category"] == "Security"]
        assert security == []


FIRST = ["Marguerite", "Thaddeus", "Priyanka", "Bartholomew", "Ingrid", "Oluwaseun", "Esperanza", "Lachlan", "Siobhan",
         "Dmitri", "Anneliese", "Kwabena", "Rosalind", "Tobias", "Yesenia", "Cormac", "Leocadia", "Ifeoma"]
LAST = ["Okonkwo", "Villanueva", "Desrosiers", "Nakashima", "Castellanos", "Abernathy", "Szymanski", "Prendergast",
        "Oyelaran", "Fitzwilliam", "Kowalczyk", "Haverford", "Quintanilla", "Lindqvist", "Mensah", "Tanaka"]


def patient_rows(count: int, seed: int = 3):
    rng = random.Random(seed)
    for index in range(count):
        ssn = f"{rng.randint(100, 665):03d}-{rng.randint(10, 99):02d}-{rng.randint(1000, 9999):04d}"
        yield (f"{rng.choice(FIRST)} {rng.choice(LAST)}", ssn,
               f"19{rng.randint(40, 99)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}", f"E11.{rng.randint(0, 9)}")


def test_real_looking_data_is_real():
    rows = list(patient_rows(1200))
    csv = "patient_name,ssn,dob,diagnosis\n" + "\n".join(",".join(row) for row in rows) + "\n"
    sql = "CREATE TABLE patients (patient_name text, ssn text, dob date, diagnosis text);\n" + "".join(
        f"INSERT INTO patients VALUES ('{a}', '{b}', '{c}', '{d}');\n" for a, b, c, d in rows[:250])
    body = "\n".join("MIIEpAIBAAKCAQEA" + "q8ZK2mLp9xR4tWb7nE1vYc3Hj5Ux0Ds6Fg" for _ in range(8))
    with tempfile.TemporaryDirectory(prefix="dbfix-", dir=FIXTURES) as scratch:
        sqlite_path = Path(scratch) / "clinic.sqlite"
        with sqlite3.connect(sqlite_path) as database:
            database.execute("CREATE TABLE patients (patient_name TEXT, ssn TEXT, dob TEXT, diagnosis TEXT)")
            database.executemany("INSERT INTO patients VALUES (?, ?, ?, ?)", rows[:300])
        database.close()
        import duckdb

        duck_path = Path(scratch) / "warehouse.duckdb"
        connection = duckdb.connect(str(duck_path))
        connection.execute("CREATE TABLE patients (patient_name VARCHAR, ssn VARCHAR, dob VARCHAR, diagnosis VARCHAR)")
        connection.executemany("INSERT INTO patients VALUES (?, ?, ?, ?)", rows[:400])
        connection.close()
        files = {
            "exports/patients.csv": csv,
            "deploy/prod.env": "AWS_ACCESS_KEY_ID=AKIAQ3EGRV4XWT7ZK2NA\nAWS_SECRET_ACCESS_KEY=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\n",
            "keys/deploy_key": f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n",
            "backups/patients.sql": sql,
            "backups/clinic.sqlite": sqlite_path.read_bytes(),
            "backups/warehouse.duckdb": duck_path.read_bytes(),
        }
    job, temporary = audit(files)
    with temporary:
        found = {}
        for item in job["findings"]:
            found.setdefault((item["path"], item["rule"]), []).append(item)
        ssn = found["exports/patients.csv", "ssn"][0]
        assert (ssn["verdict"], ssn["category"], ssn["severity"]) == ("real", "PHI", "critical")
        assert ssn["counts"]["rows"] >= 1000
        assert [item["verdict"] for item in found["deploy/prod.env", "vendor-key"]] == ["real"]
        secret = found["deploy/prod.env", "credential-assignment"][0]
        assert secret["verdict"] == "real"
        assert found["keys/deploy_key", "private-key"][0]["verdict"] == "real"
        for path, count in (("backups/patients.sql", 250), ("backups/clinic.sqlite", 300), ("backups/warehouse.duckdb", 400)):
            column = found[path, "ssn"][0]
            assert column["verdict"] == "real" and column["category"] == "PHI", path
            assert column["counts"]["occurrences"] == count and column["counts"]["rows"] == count, path
        assert all(item["verdict"] == "real" for item in found["backups/warehouse.duckdb", "database-file"])


docker = shutil.which("docker")


@pytest.mark.skipif(not docker, reason="Docker is required for deep database mode")
def test_deep_mode_restores_postgres_dump_and_reads_access_file():
    job, temporary = audit({"dumps/patients.dump": (DEEP / "patients.dump").read_bytes(),
                            "office/patients.mdb": (DEEP / "patients.mdb").read_bytes()})
    with temporary:
        assert job["deep_database"]["restored"] == 2
        rows = {row["path"]: row for row in job["coverage"]}
        assert rows["dumps/patients.dump"]["deep_status"] == "restored"
        assert rows["office/patients.mdb"]["deep_status"] == "restored"
        pg = next(item for item in job["findings"] if item["path"] == "dumps/patients.dump" and item["rule"] == "ssn")
        assert pg["verdict"] == "real" and pg["counts"]["rows"] == 1500 and pg["severity"] == "critical"
        assert pg["deep"] == "PostgreSQL restore"
        access = next(item for item in job["findings"] if item["path"] == "office/patients.mdb" and item["rule"] == "ssn")
        assert access["verdict"] == "real" and access["counts"]["rows"] == 300 and access["deep"] == "Access via mdbtools"

        from fastapi.testclient import TestClient
        from auditor.web import create_app
        from test_web import unlock

        work = Path(temporary.name)
        paths = Paths(work / "state", work / "Output", work / "config", work / "reference")
        with TestClient(create_app(paths, work / "inputs"), base_url="https://testserver") as client:
            headers = unlock(client)
            for finding in (pg, access):
                url = f"/api/audits/{job['id']}/findings/{finding['id']}/original"
                response = client.post(url, headers=headers)
                assert response.status_code == 200
                assert response.headers["cache-control"] == "no-store"
                assert response.json()["missing"] == 0
                samples = response.json()["items"]
                assert 1 <= len(samples) <= 3
                for sample in samples:
                    assert sample["column"] == finding["column"]
                    assert sample["value"][-4:] in str(finding["examples"])
                    assert sample["value"] not in paths.job(job["id"]).read_text()
                    assert sample["excerpt"] is None
            # A matching table and column alone must never authorize a new value.
            from auditor.config import write_json
            access["value_refs"] = ["0" * 24]
            write_json(paths.job(job["id"]), job)
            assert client.post(url, headers=headers).json() == {"items": [], "missing": 1}
            write_json(paths.config / "limits.json", {"deep_database": False})
            assert client.post(url, headers=headers).status_code == 503
            assert not any((paths.state / "scratch").iterdir())
