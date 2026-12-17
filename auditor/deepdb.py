"""Deep database mode (v2 section 7).

The coordinator never reads input. It asks a separate offline unit (no network; read-only input; a private scratch
directory) to copy each candidate database, restore the copy in a disposable container and query every row with the
same placeholder engine. Containers run with ``--network none --read-only``, tmpfs storage, CPU and memory limits,
the ``auditor-db-`` name prefix, and are removed when done. Only the scratch copy is mounted, never Target.
If a restore fails, the quick strings pass stays in place and the gap is recorded.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath

from .config import BASE, Paths, approved_root

DOCKER = "/usr/bin/docker"
IMAGES = {
    "postgres": "auditor-db-postgres:16",
    "access": "auditor-mdbtools:1",
    "mssql": "auditor-db-mssql:2022",
    "mariadb": "auditor-db-mariadb:11.4",
}
ENGINE_LABELS = {"postgres": "PostgreSQL restore", "access": "Access via mdbtools", "mssql": "SQL Server restore"}
ROW_LIMIT = 1_000_000
OUTPUT_LIMIT = 512 * 1024**2


# ---------------------------------------------------------------------------
# Coordinator side
# ---------------------------------------------------------------------------

def candidates(job: dict) -> list[dict]:
    return [{"file_id": row["id"], "engine": row["deep_candidate"]} for row in job.get("coverage", [])
            if row.get("deep_candidate") in ENGINE_LABELS]


def deep_pass(paths: Paths, job: dict, findings: dict, root: Path, contexts: dict, limits) -> None:
    wanted = candidates(job)
    gaps = [row for row in job.get("coverage", []) if row.get("deep_candidate") and row["deep_candidate"] not in ENGINE_LABELS]
    for row in gaps:
        note = "Deep mode is not available for this server database format; approximate strings pass only"
        if note not in row["reasons"]:
            row["reasons"].append(note)
    if not wanted:
        return
    from .isolation import deep_process
    from .jobs import new_id

    started = time.monotonic()
    job["phases"] = ["deep database"]
    results = {}
    try:
        with deep_process(root, paths, "auditor-deepdb-" + new_id(), wanted, limits.deep_database_seconds) as process:
            output, _ = process.communicate(timeout=limits.deep_database_seconds + 60)
        for line in output.splitlines():
            if line.strip():
                message = json.loads(line)
                results[message["file_id"]] = message
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        job["errors"].append(f"Deep database mode did not finish: {type(error).__name__}")
    rows = {row["id"]: row for row in job["coverage"]}
    for item in wanted:
        message = results.get(item["file_id"])
        row = rows.get(item["file_id"])
        if row is None:
            continue
        label = ENGINE_LABELS[item["engine"]]
        if not message or message.get("status") != "restored":
            reason = (message or {}).get("reason") or "no result"
            row["reasons"].append(f"Deep mode ({label}) failed: {reason}. Approximate strings pass only")
            row["deep_status"] = "failed"
            continue
        # The restored rows replace the approximate pass for this file.
        for identity in [key for key, group in findings.items()
                         if group["file_id"] == item["file_id"] and group["category"] in {"PII", "PHI"}]:
            findings.pop(identity)
        for group in message["findings"]:
            group["deep"] = label
            findings[group["id"]] = group
        contexts.update(message.get("contexts") or {})
        row["reasons"] = [reason for reason in row["reasons"] if not reason.startswith("Approximate")]
        row["reasons"].append(f"Deep mode: {label}; {message['tables']} table(s), {message['rows']:,} row(s) read")
        row["status"] = "inspected"
        row["deep_status"] = "restored"
    job["durations"]["deep database"] = time.monotonic() - started
    job["deep_database"] = {"candidates": len(wanted), "restored": sum(1 for r in results.values() if r.get("status") == "restored"),
                            "seconds": round(time.monotonic() - started, 2)}


# ---------------------------------------------------------------------------
# Offline unit side
# ---------------------------------------------------------------------------

def container_args(name: str, image: str, mount: Path, *, memory: str, cpus: str, tmpfs: list[str], user: str | None,
                   env: dict | None = None) -> list[str]:
    args = [DOCKER, "run", "--rm", "--name", name, "--network", "none", "--read-only", "--memory", memory,
            "--memory-swap", memory, "--cpus", cpus, "--pids-limit", "512", "--security-opt", "no-new-privileges",
            "-v", f"{mount}:/data:ro", "--label", "auditor=deepdb"]
    for target in tmpfs:
        args += ["--tmpfs", target]
    if user:
        args += ["--user", user]
    for key, value in (env or {}).items():
        args += ["-e", f"{key}={value}"]
    return args + [image]


def run_container(args: list[str], script: str, timeout: int) -> tuple[int, bytes, bytes]:
    name = args[args.index("--name") + 1]
    try:
        process = subprocess.run([*args, "sh", "-c", script], stdin=subprocess.DEVNULL, capture_output=True,
                                 timeout=timeout, check=False, env={"PATH": "/usr/bin:/bin", "DOCKER_CONFIG": "/tmp/docker"})
        return process.returncode, process.stdout[:OUTPUT_LIMIT], process.stderr[-4000:]
    finally:
        subprocess.run([DOCKER, "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=30, check=False, env={"PATH": "/usr/bin:/bin", "DOCKER_CONFIG": "/tmp/docker"})


def split_tables(output: bytes, marker: str):
    """Yield (table, total, headers, rows) from marker-delimited CSV output."""
    text = output.decode("utf-8", "replace")
    blocks = text.split(marker + "\t")[1:]
    for block in blocks:
        header_line, _, body = block.partition("\n")
        table, _, total = header_line.partition("\t")
        reader = csv.reader(io.StringIO(body))
        headers = next(reader, [])
        rows = [(number + 2, row) for number, row in enumerate(reader) if row]
        try:
            count = int(total.strip() or len(rows))
        except ValueError:
            count = len(rows)
        yield table.strip(), count, headers, rows


POSTGRES_SCRIPT = r"""
set -e
export PGDATA=/var/lib/postgresql/data
initdb -D "$PGDATA" -U postgres --auth=trust >/dev/null 2>&1
pg_ctl -D "$PGDATA" -o "-c listen_addresses='' -k /tmp -c fsync=off" -w start >/dev/null 2>&1
if head -c 5 /data/input | grep -q PGDMP; then
  pg_restore -h /tmp -U postgres -d postgres --no-owner --no-privileges /data/input >/dev/null 2>/tmp/restore.err || true
else
  psql -h /tmp -U postgres -d postgres -q -v ON_ERROR_STOP=0 -f /data/input >/dev/null 2>/tmp/restore.err || true
fi
psql -h /tmp -U postgres -d postgres -At -F "$(printf '\t')" -c "SELECT table_schema, table_name FROM information_schema.tables WHERE table_type='BASE TABLE' AND table_schema NOT IN ('pg_catalog','information_schema') ORDER BY 1,2" > /tmp/tables
test -s /tmp/tables || { echo "NO_TABLES" >&2; exit 3; }
while IFS="$(printf '\t')" read -r schema table; do
  total=$(psql -h /tmp -U postgres -d postgres -At -c "SELECT count(*) FROM \"$schema\".\"$table\"")
  printf '%s\t%s.%s\t%s\n' "$MARKER" "$schema" "$table" "$total"
  psql -h /tmp -U postgres -d postgres -q -c "COPY (SELECT * FROM \"$schema\".\"$table\" LIMIT $ROWS) TO STDOUT WITH CSV HEADER"
done < /tmp/tables
"""
ACCESS_SCRIPT = r"""
set -e
mdb-tables -1 /data/input > /tmp/tables
test -s /tmp/tables || { echo "NO_TABLES" >&2; exit 3; }
while IFS= read -r table; do
  [ -z "$table" ] && continue
  printf '%s\t%s\t\n' "$MARKER" "$table"
  mdb-export -D '%Y-%m-%d' /data/input "$table" | head -n $((ROWS + 1))
done < /tmp/tables
"""
MSSQL_SCRIPT = r"""
set -e
SQLCMD=$(ls /opt/mssql-tools*/bin/sqlcmd | head -n1)
/opt/mssql/bin/sqlservr >/tmp/server.log 2>&1 &
for i in $(seq 1 90); do $SQLCMD -C -S localhost -U sa -P "$MSSQL_SA_PASSWORD" -Q "SELECT 1" >/dev/null 2>&1 && break; sleep 1; done
Q() { $SQLCMD -C -S localhost -U sa -P "$MSSQL_SA_PASSWORD" -h -1 -W -s "$(printf '\t')" -Q "SET NOCOUNT ON; $1"; }
MOVES=$(Q "RESTORE FILELISTONLY FROM DISK='/data/input'" | awk -F '\t' 'NF>2 {printf "MOVE N'"'"'%s'"'"' TO N'"'"'/var/opt/mssql/data/f%d'"'"', ", $1, NR}')
Q "RESTORE DATABASE audited FROM DISK='/data/input' WITH ${MOVES} REPLACE" >/dev/null
Q "SELECT TABLE_SCHEMA + '.' + TABLE_NAME FROM audited.INFORMATION_SCHEMA.TABLES WHERE TABLE_TYPE='BASE TABLE'" > /tmp/tables
test -s /tmp/tables || { echo "NO_TABLES" >&2; exit 3; }
while IFS= read -r table; do
  [ -z "$table" ] && continue
  printf '%s\t%s\t\n' "$MARKER" "$table"
  $SQLCMD -C -S localhost -U sa -P "$MSSQL_SA_PASSWORD" -d audited -W -s "," -Q "SET NOCOUNT ON; SELECT TOP ($ROWS) * FROM $table" | sed '2d'
done < /tmp/tables
"""


def restore(engine: str, copy: Path, name: str, seconds: int):
    marker = "@@AUDITOR-" + secrets.token_hex(8)
    environment = {"MARKER": marker, "ROWS": str(ROW_LIMIT)}
    if engine == "postgres":
        args = container_args(name, IMAGES["postgres"], copy.parent, memory="2g", cpus="2", user="70:70",
                              tmpfs=["/var/lib/postgresql/data:rw,uid=70,gid=70,mode=0700,size=4g", "/tmp:rw,size=256m", "/var/run/postgresql:rw,uid=70,gid=70"],
                              env=environment)
        code, output, error = run_container(args, POSTGRES_SCRIPT, seconds)
    elif engine == "access":
        args = container_args(name, IMAGES["access"], copy.parent, memory="1g", cpus="1", user="10001:10001",
                              tmpfs=["/tmp:rw,size=64m"], env=environment)
        code, output, error = run_container(args, ACCESS_SCRIPT, seconds)
    elif engine == "mssql":
        environment.update({"ACCEPT_EULA": "Y", "MSSQL_PID": "Developer", "MSSQL_SA_PASSWORD": "Aud!" + secrets.token_urlsafe(18)})
        args = container_args(name, IMAGES["mssql"], copy.parent, memory="3g", cpus="2", user=None,
                              tmpfs=["/var/opt/mssql:rw,size=8g", "/tmp:rw,size=256m", "/.system:rw,size=64m"], env=environment)
        code, output, error = run_container(args, MSSQL_SCRIPT, seconds)
    else:
        raise ValueError("Unsupported engine")
    if code != 0 or marker.encode() not in output:
        reason = "the database contained no readable tables" if b"NO_TABLES" in error else (
            "the restore did not complete (version mismatch, corruption or unsupported format)")
        return None, reason
    return list(split_tables(output, marker)), ""


def verified_samples(obs, requested: dict) -> list[dict]:
    """Only release values whose keyed fingerprints were recorded in the original audit."""
    from .detect import opaque
    from .spotcheck import ORDER

    items = []
    for identity, refs in requested.items():
        if identity not in obs.groups:
            continue
        group = obs.groups[identity]
        samples = sorted(obs.raw[identity]["values"], key=lambda sample: ORDER.get(sample[1], 4))
        matched = 0
        for value, verdict, _ in samples:
            if opaque(obs.key, "value", value.casefold()) not in refs:
                continue
            items.append({"evidence_id": identity, "path": obs.name, "member": None,
                          "line": None, "column": group["column"], "value": value, "excerpt": None,
                          "detail": f"Verified in the restored database ({verdict.replace('_', ' ')})."})
            matched += 1
            if matched == 3:
                break
    return items


def unit_main() -> int:
    from .detect import Observations, opaque
    from .inventory import inventory, open_root, read_entry
    from .tool_settings import ToolSettings, allowlist

    parser = argparse.ArgumentParser()
    parser.add_argument("root")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--candidates", required=True)
    parser.add_argument("--seconds", type=int, default=600)
    args = parser.parse_args()
    os.umask(0o022)
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            with socket.socket(family):
                return 77
        except OSError:
            continue
    wanted = {item["file_id"]: item for item in json.loads(args.candidates)}
    paths = Paths(config=args.config)
    key = paths.evidence_key(create=False)
    limits = paths.limits()
    rules = allowlist(ToolSettings())
    root = open_root(approved_root(args.root))
    scratch = args.scratch
    deadline = time.monotonic() + args.seconds
    try:
        entries, _ = inventory(root, limits.max_files)
        for name, entry in entries.items():
            file_id = opaque(key, "file", name)
            candidate = wanted.get(file_id)
            if not candidate:
                continue
            engine = candidate["engine"]
            result = {"file_id": file_id, "engine": engine, "status": "failed", "reason": "", "findings": [],
                      "contexts": {}, "tables": 0, "rows": 0}
            directory = scratch / ("db-" + secrets.token_hex(6))
            try:
                if time.monotonic() > deadline:
                    raise TimeoutError("deep mode time budget used")
                data, truncated = read_entry(root, entry, 4 * 1024**3)
                if truncated:
                    raise ValueError("database exceeds the deep mode size limit")
                directory.mkdir(mode=0o755)
                copy = directory / "input"
                copy.write_bytes(data)
                copy.chmod(0o444)
                del data
                tables, reason = restore(engine, copy, "auditor-db-" + secrets.token_hex(6),
                                         max(1, int(deadline - time.monotonic())))
                if tables is None:
                    result["reason"] = reason
                else:
                    obs = Observations(key, name, "", "Database rows", allowlist=rules, role="data")
                    for table, total, headers, rows in tables:
                        obs.table(table, headers, iter(rows), total=total)
                        result["tables"] += 1
                        result["rows"] += len(rows)
                    if "evidence" in candidate:
                        result["items"] = verified_samples(obs, candidate["evidence"])
                    else:
                        result["findings"] = obs.findings
                        result["contexts"] = obs.contexts()
                    result["status"] = "restored"
            except (OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as error:
                if isinstance(error, FileNotFoundError) and not Path(DOCKER).exists():
                    result["reason"] = "Docker is not installed (see docs/SETUP.md, deep database mode)"
                else:
                    result["reason"] = str(error)[:120] if isinstance(error, (ValueError, TimeoutError)) else type(error).__name__
            finally:
                shutil.rmtree(directory, ignore_errors=True)
            print(json.dumps(result, ensure_ascii=True), flush=True)
    finally:
        os.close(root)
    return 0


def deep_candidate(name: str, data: bytes) -> str | None:
    """Worker-side classification of inputs that deep mode can restore."""
    suffix = PurePosixPath(name.lower()).suffix
    if suffix in {".mdb", ".accdb"} or data[4:19] in {b"Standard Jet DB", b"Standard ACE DB"}:
        return "access"
    if data.startswith(b"PGDMP"):
        return "postgres"
    if suffix == ".sql" and b"PostgreSQL database dump" in data[:4096]:
        return "postgres"
    if suffix == ".bak" and data[:4] == b"TAPE":
        return "mssql"
    if suffix in {".mdf", ".ldf", ".ndf"}:
        return "mssql-files"
    if suffix in {".ibd", ".frm", ".myd", ".myi"}:
        return "mysql-files"
    if PurePosixPath(name).name == "PG_VERSION":
        return "postgres-datadir"
    if suffix == ".wt":
        return "mongodb-files"
    if PurePosixPath(name).name == "dump.rdb" or suffix == ".rdb":
        return "redis-files"
    return None


if __name__ == "__main__":
    sys.exit(unit_main())
