"""Synthetic exports and directory trees."""
import io
import os
import tempfile
from datetime import date
from pathlib import Path

import pytest
from docx import Document
from openpyxl import Workbook

from auditor.config import FIXTURES, Limits
from auditor.detect import Observations
from auditor.extract import Budget, parse
from auditor.inventory import inventory, read_entry
from auditor.worker import SharedExpansion, queue_chunks
from test_formats import pdf

HEADERS = ["Hospital Account ID", "SSN", "Date of Birth"]
ROW = ["H847251", "372-84-5916", "1985-04-27"]


def parts(name, data):
    limits = Limits()
    shared = SharedExpansion(limits.expansion_bytes)
    try:
        return list(parse(data, name, "", Budget(limits, shared, len(data))))
    finally:
        shared.close()


def findings(name, data):
    result = {}
    for part in parts(name, data):
        obs = Observations(b"k", name, part.member, part.kind)
        for table in part.tables:
            obs.table(table.name, table.headers, table.rows)
        result.update({f["rule"]: f for f in obs.findings})
    return result


@pytest.mark.parametrize("delimiter", ["|", ",", "\t", ";"])
@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_dat(delimiter, encoding):
    data = "\n".join(delimiter.join(row) for row in (HEADERS, ROW))
    result = findings("accounts.dat", data.encode(encoding))
    assert result["ssn"]["category"] == result["date-of-birth"]["category"] == "PHI"


def test_dat_fallback():
    assert parts("notes.dat", b"plain text")[0].text == "plain text"
    assert parts("unknown.dat", b"\x00\xff\x01")[0].skipped
    assert parts("message.dat", b"MSH|a|b\nPID|c|d")[0].health


def test_excel_dates_and_row_scope():
    book = Workbook()
    book.active.append(HEADERS)
    book.active.append([ROW[0], None, date.fromisoformat(ROW[2])])
    book.active.append([None, ROW[1], None])
    output = io.BytesIO()
    book.save(output)
    result = findings("accounts.xlsx", output.getvalue())
    assert result["date-of-birth"]["category"] == "PHI"
    assert result["date-of-birth"]["counts"]["phi_rows"] == 1
    assert result["ssn"]["category"] == "PII"


@pytest.mark.parametrize("header,value", [("Account ID", ROW[0]), ("Hospital Account ID", "N/A"),
                                           ("Hospital Account ID", ""), ("Patient Account Number", "dummy")])
def test_no_health_context(header, value):
    result = findings("accounts.csv", f"{header},SSN\n{value},{ROW[1]}\n".encode())
    assert result["ssn"]["category"] == "PII"


def test_word_table():
    document = Document()
    table = document.add_table(rows=0, cols=3)
    for values in (HEADERS, ROW):
        for cell, value in zip(table.add_row().cells, values):
            cell.text = value
    output = io.BytesIO()
    document.save(output)
    assert findings("accounts.docx", output.getvalue())["ssn"]["category"] == "PHI"


def test_pdf_without_poppler(monkeypatch):
    with tempfile.TemporaryDirectory(dir=FIXTURES) as folder:
        path = Path(folder) / "file.pdf"
        pdf(path, "synthetic text layer")
        monkeypatch.setattr("auditor.extract.shutil.which", lambda _: None)
        assert "synthetic text layer" in parts(path.name, path.read_bytes())[0].text
        assert parts(path.name, b"%PDF-broken")[0].skipped


def test_nested_batches():
    with tempfile.TemporaryDirectory(dir=FIXTURES) as folder:
        base = Path(folder).joinpath(*(["level"] * 30))
        for i in range(120):
            path = base / str(i)
            path.mkdir(parents=True)
            (path / "row.txt").write_bytes(str(i).encode())
        root = os.open(folder, os.O_DIRECTORY)
        try:
            entries, gaps = inventory(root, 500)
            assert not gaps
            batches = queue_chunks([e for e in entries.values() if e.name.endswith(".txt")])
            assert len(batches) == 10
            assert {read_entry(root, e, 20)[0] for batch, _ in batches for e in batch} == {
                str(i).encode() for i in range(120)}
        finally:
            os.close(root)


@pytest.mark.parametrize("encoding", ["ascii", "utf-16-le"])
def test_word_stream(encoding):
    from auditor.extract import legacy_word

    body = "Synthetic document text".encode(encoding)
    header = bytearray(512)
    header[:2] = b"\xec\xa5"
    header[24:28] = len(header).to_bytes(4, "little")
    header[28:32] = (len(header) + len(body)).to_bytes(4, "little")
    part = legacy_word("", bytes(header) + body)
    assert part.text == "Synthetic document text" and part.reason
    header[11] = 1
    assert legacy_word("", bytes(header) + body).skipped


def test_full_scan_excel_account_context():
    from test_regression import audit

    book = Workbook()
    book.active.append(HEADERS)
    book.active.append([ROW[0], ROW[1], date.fromisoformat(ROW[2])])
    output = io.BytesIO()
    book.save(output)
    job, temporary = audit({"exports/billing/accounts.xlsx": output.getvalue()})
    with temporary:
        rules = {f["rule"] for f in job["findings"] if f["category"] == "PHI" and f["verdict"] == "real"}
        assert {"ssn", "date-of-birth", "member-id"} <= rules
        assert ROW[1] not in str(job)
