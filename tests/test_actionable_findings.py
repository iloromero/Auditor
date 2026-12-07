from io import BytesIO

from docx import Document

from auditor.config import FIXTURES
from auditor.detect import Observations
from auditor.extract import tabular
from auditor.findings import category_totals, groups, verdict_counts
from auditor.jobs import fresh_job
from auditor.progress import model_activity
from auditor.report import report_bytes
from test_engine import corpus  # noqa: F401 - pytest fixture


def test_grouped_findings_and_v2_word_report():
    key = b"synthetic-key"
    text = Observations(key, "website/.env", "", "Text")
    text.text("password=12345\nAPI_TOKEN=Vq8zK2mLp9xR4tWb7nE1\nDB_PASSWORD=pwd\nSMTP_PASSWORD=pwd\n")
    content = tabular("", "patient_name,mrn,diagnosis\nTest Person,MRN-0000,training\nTest Person,MRN-0000,x\n", ",")
    data = Observations(key, "exports/patients.csv", "", content.kind)
    data.text(content.text, tabular=True)
    for table in content.tables:
        data.table(table.name, table.headers, table.rows, total=table.total)
    findings = text.findings + data.findings
    secrets = [item for item in text.findings if item["rule"] == "credential-assignment"]
    # One group per file and rule, with the verdict breakdown.
    assert len(secrets) == 1 and secrets[0]["counts"]["occurrences"] == 4
    assert secrets[0]["verdict"] == "real" and secrets[0]["counts"]["placeholder"] == 3
    assert all(item["verdict"] == "placeholder" for item in data.findings)
    assert verdict_counts(findings)["placeholder"] == len(data.findings)
    counts, files = category_totals(findings)
    assert files == {"Secrets": 1} and counts["Secrets", "high"] == 1
    assert len(groups(findings)) == 2

    job = fresh_job("0" * 24, FIXTURES)
    job["findings"] = findings
    cover = Document(BytesIO(report_bytes(job, 10)))
    rendered = "\n".join(paragraph.text for paragraph in cover.paragraphs)
    assert "Real issues by file" in rendered and "Needs review" in rendered
    assert "Appendix A · Placeholders and not-sensitive detections" in rendered
    assert rendered.count("\nwebsite/.env\n") == 1
    assert "Vq8zK2mLp9xR4tWb7nE1" not in rendered and "MRN-0000" not in rendered
    assert all(item["id"] not in rendered and item["file_id"] not in rendered for item in findings)


def test_model_activity_reports_active_work_and_measured_average():
    job = {
        "phases": ["correlation"],
        "models": {"Primary": "primary-model · ready", "Helper 2": "helper-model · ready"},
        "review_batches": [
            {"endpoint": "Primary", "status": "reviewing", "evidence_ids": ["a"]},
            {"endpoint": "Helper 2", "status": "reviewed", "evidence_ids": ["b", "c"], "elapsed_seconds": 0.6},
        ],
    }
    primary, helper = model_activity(job)
    assert "Cross-checking" in primary.task
    assert primary.average_seconds_per_observation is None
    assert helper.observations == 2 and helper.average_seconds_per_observation == 0.3


def test_v2_model_activity_shows_contributions():
    job = {"phases": [], "model_review_version": 2, "models": {},
           "model_contributions": {"Helper 1": {"tasks": 12, "removed_as_placeholder": 9, "confirmed_real": 2,
                                              "needs_you": 1, "escalations": 1, "agreement_rate": 0.75,
                                              "correlation_passes": 0, "average_seconds": 0.6, "status": "ready"}}}
    (helper,) = model_activity(job)
    assert "9 removed as placeholders" in helper.task and "75% agreement with the primary model" in helper.task
    assert helper.observations == 12


def test_report_is_navigable_and_tables_fit_the_page(corpus):
    """Contents and file links resolve, tables fit the page width, headers repeat and narrow tables stay compact."""
    import re
    import zipfile

    from auditor.jobs import new_id, scan

    root, paths = corpus
    job = scan(paths, root, new_id(), 2, offline=True)
    data = report_bytes(job, 10)
    xml = zipfile.ZipFile(BytesIO(data)).read("word/document.xml").decode()
    anchors = set(re.findall(r'w:anchor="([^"]+)"', xml))
    targets = set(re.findall(r'w:bookmarkStart w:id="\d+" w:name="([^"]+)"', xml))
    assert {"sec-summary", "sec-real", "sec-review", "sec-a", "sec-d"} <= anchors and anchors <= targets
    assert "<w:tblHeader" in xml and 'w:instr="PAGE"' in zipfile.ZipFile(BytesIO(data)).read("word/footer1.xml").decode()
    document = Document(BytesIO(data))
    section = document.sections[0]
    width = section.page_width - section.left_margin - section.right_margin
    for table in document.tables:
        assert sum(column.width for column in table.columns) <= width + 10
    summary = next(table for table in document.tables if table.rows[0].cells[0].text == "Category")
    assert sum(column.width for column in summary.columns) < width * 0.75  # numbers do not stretch across the page
    rendered = "\n".join(paragraph.text for paragraph in document.paragraphs)
    assert "Contents" in rendered and "Target unchanged: verified" in rendered
