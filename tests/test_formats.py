import os
import subprocess
import tempfile

import pytest
from pathlib import Path
from zipfile import ZipFile

from openpyxl import Workbook
from PIL import Image, ImageDraw, ImageFont
from pydicom.dataset import FileDataset, FileMetaDataset
from pydicom.uid import ExplicitVRLittleEndian

from auditor.config import BASE, FIXTURES, PYTHON, Paths, write_json
from auditor.evidence_source import query_source
from auditor.isolation import systemd_args, worker_properties
from auditor.jobs import new_id, scan
from test_engine import CANARY


def pdf(path: Path, text: str) -> None:
    stream = f"BT /F1 18 Tf 50 700 Td ({text}) Tj ET".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    data = b"%PDF-1.4\n"
    offsets = []
    for index, obj in enumerate(objects, 1):
        offsets.append(len(data))
        data += f"{index} 0 obj\n".encode() + obj + b"\nendobj\n"
    cut = len(data)
    data += b"xref\n0 6\n0000000000 65535 f \n"
    data += b"".join(f"{offset:010} 00000 n \n".encode() for offset in offsets)
    data += f"trailer\n<< /Root 1 0 R /Size 6 >>\nstartxref\n{cut}\n%%EOF\n".encode()
    path.write_bytes(data)


def test_structured_formats_and_packed_history():
    with tempfile.TemporaryDirectory(prefix="formats-", dir=FIXTURES) as temporary:
        work = Path(temporary)
        root = work / "inputs"
        root.mkdir()
        workbook = Workbook()
        workbook.active.append(["patient_name", "mrn", "diagnosis"])
        workbook.active.append(["Fictional Person", "FIXTURE-004", "sample diagnosis"])
        workbook.save(root / "clinical.xlsx")
        dicom_path = root / "sample.dcm"
        metadata = FileMetaDataset()
        metadata.TransferSyntaxUID = ExplicitVRLittleEndian
        dicom = FileDataset(str(dicom_path), {}, file_meta=metadata, preamble=b"\0" * 128)
        dicom.PatientName = "Fixture^Person"
        dicom.PatientID = "FICTIONAL-ONLY-715"
        dicom.save_as(dicom_path)
        pdf(root / "sample.pdf", "password=" + CANARY)
        image = Image.new("RGB", (1000, 180), "white")
        draw = ImageDraw.Draw(image)
        draw.text((24, 50), f"DEBUG=True\npassword={CANARY}", fill="black",
                  font=ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 27))
        image.save(root / "sample.png")
        repo = root / "repo"
        repo.mkdir()
        git_env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                   "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.com",
                   "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.com"}

        def git(*options):
            subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *options], cwd=repo, env=git_env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)

        git("init", "-q")
        (repo / "past.env").write_text(f"password={CANARY}\n")
        git("add", "past.env")
        git("commit", "-qm", "fixture add")
        git("rm", "past.env")
        git("commit", "-qm", "fixture remove")
        git("gc", "--prune=now")
        (root / "documents.eml").write_text(
            "From: fixture@example.com\nSubject: synthetic\nContent-Type: text/plain\n\npassword=" + CANARY)
        (root / "requirements.txt").write_text("example-package==1.0.0\n")
        paths = Paths(work / "state", work / "output", work / "private", work / "reference")
        job = scan(paths, root, new_id(), 4, offline=True)
        findings = job["findings"]
        assert CANARY not in str(job)
        assert any(item["kind"] == "Spreadsheet" and item["rule"] in {"person-name", "mrn"} for item in findings)
        assert {"PDF", "DICOM", "Image OCR", "Git history", "Email"}.issubset({item["kind"] for item in findings})
        dicom_finding = next(item for item in findings if item["kind"] == "DICOM" and item["rule"] == "healthcare-record")
        sample, = query_source("spotcheck", job, root, paths, {dicom_finding["file_id"]: [dicom_finding["id"]]}, 42)
        assert sample["value"] == "Fixture Person"
        assert any(item["kind"] == "Git history" and item["member"] and item["category"] == "Secrets"
                   for item in findings)


@pytest.mark.skipif(not Path("/usr/bin/strace").exists(), reason="strace is needed to watch for network calls (apt install strace)")
def test_presidio_worker_makes_no_dns_lookup():
    with tempfile.TemporaryDirectory(prefix="dns-check-", dir=FIXTURES) as temporary:
        work = Path(temporary)
        root = work / "inputs"
        root.mkdir()
        (root / "fixture.txt").write_text("Seen today: Jordan Blackwood, DOB: 1972-03-04, diagnosis: E11.9 follow-up.\n")
        paths = Paths(work / "state", work / "output", work / "private", work / "reference")
        paths.prepare()
        paths.evidence_key()
        write_json(paths.config / "limits.json", {"use_presidio": True})
        wrapped = systemd_args("auditor-test-" + new_id(), worker_properties(root, paths), pipe=True)
        result = subprocess.run([*wrapped, "/usr/bin/strace", "-f", "-e", "trace=network",
                                 str(PYTHON), "-B", "-m", "auditor.worker", "scan", str(root),
                                 "--config", str(paths.config), "--reference", str(paths.reference), "--workers", "1"],
                                cwd=BASE, capture_output=True, text=True, timeout=35, check=True)
        assert "Presidio rule pack failed" not in result.stdout
        assert "phi-record" in result.stdout
        assert "htons(53)" not in result.stderr
        assert "AF_INET" not in result.stderr.replace("socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_IP) = -1 EAFNOSUPPORT", "").replace(
            "socket(AF_INET6, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_IP) = -1 EAFNOSUPPORT", "")
