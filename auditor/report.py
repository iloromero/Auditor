"""Publish a Word report after all visible audit state is assembled."""

from __future__ import annotations

import io
import os
import tempfile
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Emu, Inches, Pt, RGBColor

from . import __version__
from .detect import CATEGORIES, SEVERITIES, VERSION
from .findings import category_totals, groups

INK, MUTED, ACCENT, LINK = "1D2624", "56645D", "144D3E", "1F5E8C"
HEADER_FILL, BAND_FILL, LABEL_FILL, BORDER = "144D3E", "F3F6F1", "EEF2EC", "C9D3C8"
SEVERITY_COLORS = {"critical": "8A1C14", "high": "A3412E", "medium": "8A6212", "low": "56645D"}
MARGIN = Inches(0.9)


def severity_key(finding: dict):
    return SEVERITIES.index(finding["severity"]), finding["path"], finding["line"] or 0, finding["id"]


# -- Word building blocks -----------------------------------------------------------------------------------
def page_width(document) -> int:
    section = document.sections[0]
    return section.page_width - section.left_margin - section.right_margin


def set_cell_fill(cell, fill: str) -> None:
    shading = OxmlElement("w:shd")
    shading.set(qn("w:val"), "clear")
    shading.set(qn("w:color"), "auto")
    shading.set(qn("w:fill"), fill)
    cell._tc.get_or_add_tcPr().append(shading)


def style_table(table) -> None:
    """Fixed layout (so the column widths hold), light borders and compact cell padding."""
    properties = table._tbl.tblPr
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    properties.append(layout)
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        element = OxmlElement(f"w:{edge}")
        element.set(qn("w:val"), "single")
        element.set(qn("w:sz"), "4")
        element.set(qn("w:space"), "0")
        element.set(qn("w:color"), BORDER)
        borders.append(element)
    properties.append(borders)
    margins = OxmlElement("w:tblCellMar")
    for edge, size in (("top", 40), ("bottom", 40), ("left", 90), ("right", 90)):
        element = OxmlElement(f"w:{edge}")
        element.set(qn("w:w"), str(size))
        element.set(qn("w:type"), "dxa")
        margins.append(element)
    properties.append(margins)


def set_widths(table, widths: list[int]) -> None:
    table.autofit = False
    for index, width in enumerate(widths):
        table.columns[index].width = Emu(width)  # the grid, which LibreOffice reads
        for cell in table.columns[index].cells:
            cell.width = Emu(width)  # each cell, which Word reads


def repeat_header(row) -> None:
    marker = OxmlElement("w:tblHeader")
    marker.set(qn("w:val"), "true")
    row._tr.get_or_add_trPr().append(marker)


def write_cell(cell, value, *, bold: bool = False, color: str | None = None, size: float = 9, align=None) -> None:
    paragraph = cell.paragraphs[0]
    paragraph.paragraph_format.space_after = Pt(0)
    if align is not None:
        paragraph.alignment = align
    run = paragraph.add_run(str(value))
    run.font.size = Pt(size)
    run.bold = bold
    if color:
        run.font.color.rgb = RGBColor.from_string(color)


def numeric(value) -> bool:
    text = str(value).replace(",", "").replace(".", "", 1).replace("%", "")
    return text.isdigit() or text in {"—", "-"}


CHARACTER = Inches(0.068)  # average width of a 9 pt character
PADDING = Inches(0.22)  # cell padding plus a little air


def column_widths(document, headings, rows) -> list[int]:
    """Widths fitted to the content: short columns (numbers, statuses) get their natural width, long text columns
    share the rest of the page width, and a table of short columns stays compact instead of spanning the page."""
    total = page_width(document)
    sample = [[str(value) for value in row] for row in rows[:400]]
    natural, weight = [], []
    for index, heading in enumerate(headings):
        lengths = sorted(len(row[index]) for row in sample) or [0]
        longest, typical = lengths[-1], lengths[len(lengths) * 9 // 10]
        # A heading can wrap onto two lines, so it needs only about half its length in width (whole words at least).
        head = max(max((len(word) for word in heading.split()), default=0), len(heading) // 2 + 1)
        natural.append(int(max(head, min(longest, 70)) * CHARACTER + PADDING))
        weight.append(max(head, min(typical, 80), 4))
    if sum(natural) <= total:
        return natural
    short = [index for index, width in enumerate(natural) if width <= Inches(1.7)]
    if sum(natural[index] for index in short) > total * 0.55:  # too many short columns to keep them all natural
        short = []
    widths = list(natural)
    room = total - sum(natural[index] for index in short)
    long_columns = [index for index in range(len(headings)) if index not in short]
    share = sum(weight[index] for index in long_columns)
    for index in long_columns:
        widths[index] = max(int(Inches(0.9)), int(room * weight[index] / share))
    excess = sum(widths) - total
    for index in sorted(long_columns, key=lambda i: -widths[i]):  # minimums can overshoot: trim the widest
        if excess <= 0:
            break
        take = min(excess, widths[index] - int(Inches(0.9)))
        widths[index] -= take
        excess -= take
    return widths


def report_table(document, headings, rows, *, widths: list[float] | None = None, links=None) -> None:
    """A readable table: column widths fitted to the content, a repeating header row, numbers aligned right.

    links, when given, maps a row index to a bookmark: that row's first cell links to it.
    """
    rows = [list(row) for row in rows]
    table = document.add_table(rows=1, cols=len(headings))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.LEFT
    style_table(table)
    numeric_columns = {index for index in range(len(headings))
                       if rows and all(numeric(row[index]) for row in rows[:300])}
    header = table.rows[0]
    repeat_header(header)
    for index, (cell, heading) in enumerate(zip(header.cells, headings)):
        set_cell_fill(cell, HEADER_FILL)
        write_cell(cell, heading, bold=True, color="FFFFFF",
                   align=WD_ALIGN_PARAGRAPH.RIGHT if index in numeric_columns else None)
    for number, row in enumerate(rows):
        cells = table.add_row().cells
        for index, (cell, value) in enumerate(zip(cells, row)):
            if number % 2:
                set_cell_fill(cell, BAND_FILL)
            if index == 0 and links and number in links:
                internal_link(cell.paragraphs[0], str(value), links[number], size=9)
                cell.paragraphs[0].paragraph_format.space_after = Pt(0)
                continue
            write_cell(cell, value, align=WD_ALIGN_PARAGRAPH.RIGHT if index in numeric_columns else None)
    set_widths(table, [int(Inches(w)) for w in widths] if widths else column_widths(document, headings, rows))
    document.add_paragraph().paragraph_format.space_after = Pt(2)


def details_table(document, pairs: list[tuple[str, str, str | None]]) -> None:
    """A two-column label | value table for one finding; a value may carry a color."""
    table = document.add_table(rows=0, cols=2)
    table.style = "Table Grid"
    style_table(table)
    for label, value, color in pairs:
        cells = table.add_row().cells
        set_cell_fill(cells[0], LABEL_FILL)
        write_cell(cells[0], label, bold=True, color=MUTED)
        write_cell(cells[1], value, bold=bool(color), color=color)
    total = page_width(document)
    set_widths(table, [int(Inches(1.45)), total - int(Inches(1.45))])
    document.add_paragraph().paragraph_format.space_after = Pt(2)


class Bookmarks:
    """Named targets for internal links (Word bookmarks)."""

    def __init__(self):
        self.next = 1

    def add(self, paragraph, name: str) -> None:
        start = OxmlElement("w:bookmarkStart")
        start.set(qn("w:id"), str(self.next))
        start.set(qn("w:name"), name)
        end = OxmlElement("w:bookmarkEnd")
        end.set(qn("w:id"), str(self.next))
        self.next += 1
        position = 1 if paragraph._p.pPr is not None else 0
        paragraph._p.insert(position, start)
        paragraph._p.append(end)


def internal_link(paragraph, text: str, anchor: str, *, size: float | None = None) -> None:
    link = OxmlElement("w:hyperlink")
    link.set(qn("w:anchor"), anchor)
    link.set(qn("w:history"), "1")
    run = OxmlElement("w:r")
    properties = OxmlElement("w:rPr")
    color = OxmlElement("w:color")
    color.set(qn("w:val"), LINK)
    underline = OxmlElement("w:u")
    underline.set(qn("w:val"), "single")
    properties.extend([color, underline])
    if size:
        font_size = OxmlElement("w:sz")
        font_size.set(qn("w:val"), str(int(size * 2)))
        properties.append(font_size)
    run.append(properties)
    content = OxmlElement("w:t")
    content.text = text
    content.set(qn("xml:space"), "preserve")
    run.append(content)
    link.append(run)
    paragraph._p.append(link)


def page_field(paragraph, instruction: str) -> None:
    field = OxmlElement("w:fldSimple")
    field.set(qn("w:instr"), instruction)
    run = OxmlElement("w:r")
    content = OxmlElement("w:t")
    content.text = "1"
    run.append(content)
    field.append(run)
    paragraph._p.append(field)


def page_break(document) -> None:
    document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


REPORT_REVISION = 5


def file_heading(entry: dict) -> str:
    return " / ".join(filter(None, (entry["path"], entry["member"])))


class Progress:
    """Counts report steps (fixed sections plus one per file written in detail) for the progress panel."""

    SECTIONS = 8  # the two issue sections, scope, appendices A to D, and saving

    def __init__(self, callback=None):
        self.callback, self.done, self.total = callback, 0, self.SECTIONS

    def add(self, steps: int) -> None:
        self.total += steps

    def step(self, label: str, steps: int = 1) -> None:
        self.done = min(self.total, self.done + steps)
        if self.callback is not None:
            self.callback(self.done, self.total, label)


def small_paragraph(document, text: str = "", *, color: str = MUTED, size: float = 9, align=None):
    paragraph = document.add_paragraph()
    paragraph.paragraph_format.space_after = Pt(4)
    if align is not None:
        paragraph.alignment = align
    if text:
        run = paragraph.add_run(text)
        run.font.size = Pt(size)
        run.font.color.rgb = RGBColor.from_string(color)
    return paragraph


def heading(document, marks: Bookmarks, text: str, level: int, name: str | None = None):
    paragraph = document.add_heading(text, level)
    if name:
        marks.add(paragraph, name)
    return paragraph


def file_index(document, files: list[dict], detail_limit: int, prefix: str) -> None:
    """One row per file, the file name linking to its section (for files written in detail)."""
    rows = []
    for entry in files:
        types = list(dict.fromkeys(issue["title"] for issue in entry["issues"]))
        rows.append([file_heading(entry), entry["severity"].title(), entry["count"],
                     ", ".join(types[:3]) + (f" and {len(types) - 3} more" if len(types) > 3 else "")])
    links = {index: f"{prefix}{index}" for index in range(min(len(files), detail_limit))}
    report_table(document, ("File", "Highest severity", "Findings", "Finding types"), rows, links=links)
    if len(files) > detail_limit:
        small_paragraph(document, f"The first {detail_limit:,} files are described in detail below; the other "
                                  f"{len(files) - detail_limit:,} appear only in this table.")


def write_issues(document, marks: Bookmarks, files: list[dict], detail_limit: int, prefix: str, back: str,
                 progress: Progress | None = None, label: str = "") -> None:
    for index, entry in enumerate(files[:detail_limit]):
        if progress is not None:
            progress.step(label)
        heading(document, marks, file_heading(entry), 2, f"{prefix}{index}")
        for issue in entry["issues"]:
            document.add_heading(f"{issue['category']} · {issue['title']}", 3)
            source = issue["verdict_source"]
            decided = "rules" if source == "rules" else "operator" if source == "operator" else source.removeprefix("model:")
            pairs = [("Severity", issue["severity"].title(), SEVERITY_COLORS.get(issue["severity"])),
                     ("Verdict", f"{issue['verdict_label']}, decided by {decided}: {issue['verdict_reason'] or issue['verdict_label']}", None),
                     ("Why it matters", issue["rationale"], None),
                     ("Counts", issue["counts"], None)]
            if issue["example"]:
                pairs.append(("Masked examples", issue["example"], None))
            pairs += [("Location", issue["location"], None),
                      ("Detected by", f"{issue['source']} · {issue['confidence']} confidence", None)]
            if issue.get("related"):
                pairs.append(("Correlated", f"With {issue['related']} finding(s) in other files.", None))
            if issue.get("approximate"):
                pairs.append(("Note", "Approximate: found by the strings pass of a database file that could not be restored.", None))
            pairs.append(("Action", issue["remediation"], ACCENT))
            details_table(document, pairs)
        back_link = small_paragraph(document, align=WD_ALIGN_PARAGRAPH.RIGHT)
        internal_link(back_link, "↑ Back to the file list", back, size=8)


def report_document(job: dict, detail_limit: int, progress: Progress | None = None):
    from .findings import HIDDEN, VERDICT_LABELS, placeholder_reasons, verdict, verdict_counts

    progress = progress or Progress()
    marks = Bookmarks()
    assembly_started = time.monotonic()
    document = Document()
    document.core_properties.title = "Auditor findings"
    document.core_properties.author = "Auditor"
    section = document.sections[0]
    section.left_margin = section.right_margin = MARGIN
    section.top_margin = section.bottom_margin = Inches(0.8)
    header = section.header.paragraphs[0]
    header.text = ""
    run = header.add_run("AUDITOR  ·  SENSITIVE DOCUMENT")
    run.font.size, run.font.color.rgb, run.bold = Pt(8), RGBColor.from_string(MUTED), True
    footer = section.footer.paragraphs[0]
    footer.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    for text, field in (("Auditor findings  ·  Page ", "PAGE"), (" of ", "NUMPAGES")):
        run = footer.add_run(text)
        run.font.size, run.font.color.rgb = Pt(8), RGBColor.from_string(MUTED)
        page_field(footer, field)
    normal = document.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10.5)
    normal.font.color.rgb = RGBColor.from_string(INK)
    for style in ("Title", "Heading 1", "Heading 2", "Heading 3"):
        document.styles[style].font.color.rgb = RGBColor.from_string(ACCENT)
    document.styles["Heading 2"].font.size = Pt(13)
    document.styles["Heading 3"].font.size = Pt(11)

    findings = job["findings"]
    real = [item for item in findings if verdict(item) == "real"]
    review = [item for item in findings if verdict(item) == "review"]
    hidden = [item for item in findings if verdict(item) in HIDDEN]
    real_files, review_files = groups(real), groups(review)
    correlations = job.get("correlations") or []
    progress.add(min(len(real_files), detail_limit) + min(len(review_files), detail_limit))

    document.add_heading("Auditor findings", 0)
    document.add_paragraph(
        "Sensitive document. This report identifies where personal, health and credential data may be stored. "
        "Limit access to authorized operators. Values are masked; paths are relative to the audit input.")
    small_paragraph(document, f"Scope {job['scope']} · started {job['started']} · report prepared {job['ended']}")
    # Contents: each entry links to its section. Word's navigation pane also lists every heading.
    contents = document.add_paragraph()
    run = contents.add_run("Contents")
    run.bold, run.font.size, run.font.color.rgb = True, Pt(12), RGBColor.from_string(ACCENT)
    entries = [("Executive summary", "sec-summary", ""),
               ("Real issues by file", "sec-real", f"{len(real_files):,} file(s)"),
               ("Needs review", "sec-review", f"{len(review_files):,} file(s)")]
    if correlations:
        entries.append(("Cross-file correlations", "sec-correlations", f"{len(correlations):,} link(s)"))
    entries += [("Scope and integrity", "sec-scope", ""), ("Appendix A · Placeholders and not-sensitive detections", "sec-a", ""),
                ("Appendix B · AI review and per-model contribution", "sec-b", ""), ("Appendix C · Coverage gaps", "sec-c", ""),
                ("Appendix D · Timings", "sec-d", "")]
    for title, anchor, note in entries:
        line = document.add_paragraph()
        line.paragraph_format.left_indent = Inches(0.2)
        line.paragraph_format.space_after = Pt(2)
        internal_link(line, title, anchor)
        if note:
            run = line.add_run(f"  ·  {note}")
            run.font.size, run.font.color.rgb = Pt(9), RGBColor.from_string(MUTED)
    small_paragraph(document, "In Word, View → Navigation Pane lists every section and file heading.")

    heading(document, marks, "Executive summary", 1, "sec-summary")
    document.add_paragraph(job["status"], style="Subtitle")
    totals = verdict_counts(findings)
    document.add_paragraph(
        f"{totals['real']:,} real findings and {totals['review']:,} that need review, in "
        f"{len(groups(real + review)):,} files. {len(hidden):,} detections were judged placeholder or not sensitive "
        "and are counted in the appendix. Each finding groups all occurrences of one rule in one file or table column.")
    if job.get("review_summary"):
        document.add_paragraph(job["review_summary"])
    counts, affected = category_totals(findings)
    report_table(document, ("Category", "Files", *map(str.title, SEVERITIES)),
                 ([category, affected.get(category, 0), *(counts[category, level] for level in SEVERITIES)]
                  for category in CATEGORIES))
    if real_files:
        document.add_heading("Priority actions", 2)
        for index, entry in enumerate(real_files[:min(8, detail_limit)]):
            issue = entry["issues"][0]
            line = document.add_paragraph(style="List Bullet")
            run = line.add_run(f"{entry['severity'].title()}  ")
            run.bold, run.font.color.rgb = True, RGBColor.from_string(SEVERITY_COLORS.get(entry["severity"], INK))
            internal_link(line, file_heading(entry), f"real-{index}")
            line.add_run(f" · {issue['title']}. {issue['remediation']}")
    comparison = job.get("comparison")
    if comparison:
        document.add_paragraph(f"Compared with the previous audit: {comparison.get('new', 0):,} new, "
                               f"{comparison.get('fixed', 0):,} fixed and {comparison.get('unchanged', 0):,} unchanged findings.")
    progress.step("Writing real issues by file")

    page_break(document)
    heading(document, marks, "Real issues by file", 1, "sec-real")
    if real_files:
        file_index(document, real_files, detail_limit, "real-")
        write_issues(document, marks, real_files, detail_limit, "real-", "sec-real", progress, "Writing real issues by file")
    else:
        document.add_paragraph("No real issues recorded.")
    progress.step("Writing findings that need review")

    page_break(document)
    heading(document, marks, "Needs review", 1, "sec-review")
    document.add_paragraph("Uncertain findings. Check the original example in the dashboard and mark each as real or false positive.")
    if review_files:
        file_index(document, review_files, detail_limit, "review-")
        write_issues(document, marks, review_files, detail_limit, "review-", "sec-review", progress, "Writing findings that need review")
    else:
        document.add_paragraph("No findings need review.")
    if correlations:
        heading(document, marks, "Cross-file correlations", 2, "sec-correlations")
        by_id = {item["id"]: item for item in findings}
        report_table(document, ("Link", "Files"),
                     ([link["note"], "; ".join(sorted({by_id[i]["path"] for i in link["ids"] if i in by_id})[:4])]
                      for link in correlations[:50]))
    progress.step("Writing scope and integrity")

    page_break(document)
    heading(document, marks, "Scope and integrity", 1, "sec-scope")
    integrity = job.get("integrity") or {}
    if integrity.get("unchanged"):
        verdict_line = "Target unchanged: verified"
    elif integrity.get("verified"):
        verdict_line = "Target changed during the audit."
    else:
        verdict_line = "Target integrity could not be fully verified."
    run = document.add_paragraph().add_run(verdict_line)
    run.bold = True
    details_table(document, [("Scope", f"{job['scope']}. Locations are relative to the input root.", None),
                             ("Scan started", str(job["started"]), None),
                             ("Scan ended", str(job.get("scan_ended") or "unavailable"), None),
                             ("Report prepared", str(job["ended"]), None)])
    changes = integrity.get("changes", [])
    if changes:
        report_table(document, ("Changed during the audit",), ([changed["path"] or "(input root)"] for changed in changes))
    small_paragraph(document, "Permissions in a copied tree may differ from the original server.")
    progress.step("Writing the appendix of hidden detections")

    page_break(document)
    heading(document, marks, "Appendix A · Placeholders and not-sensitive detections", 1, "sec-a")
    document.add_paragraph(f"{len(hidden):,} grouped detections were hidden. They stay in the audit state and the dashboard's "
                           "\"Hidden as placeholder\" view.")
    reasons = placeholder_reasons(findings)
    if reasons:
        report_table(document, ("Reason", "Groups"), reasons[:40])
    by_verdict = Counter(verdict(item) for item in hidden)
    document.add_paragraph("; ".join(f"{VERDICT_LABELS[name]}: {count:,}" for name, count in by_verdict.items()) or "None.")
    progress.step("Writing the AI review appendix")

    heading(document, marks, "Appendix B · AI review and per-model contribution", 1, "sec-b")
    document.add_paragraph(job.get("review_note", "Model review did not run."))
    contributions = job.get("model_contributions") or {}
    for name, row in contributions.items():
        document.add_heading(f"{name} · {row['model']}", 3)
        number = lambda key, digits=2: "—" if row.get(key) is None else f"{row[key]:.{digits}f}"  # noqa: E731
        details_table(document, [
            ("Endpoint", str(row["endpoint"]), None),
            ("Task types", ", ".join(row["task_types"]) or "none", None),
            ("Lanes", str(row.get("lanes", "—")), None),
            ("Tasks", f"{row['tasks']:,}", None),
            ("Outcome", f"{row['removed_as_placeholder']:,} placeholders removed · {row['confirmed_real']:,} real confirmed · "
                        f"{row['needs_you']:,} need you · {row['escalations']:,} escalated", None),
            ("Agreement with primary", "—" if row.get("agreement_rate") is None else f"{row['agreement_rate']:.0%}", None),
            ("Seconds per observation", number("effective_seconds") + " (with parallel lanes)", None),
            ("Seconds per request", number("average_seconds"), None)])
    statuses = job.get("models", {})
    if statuses:
        report_table(document, ("Server", "Status"), ([name, status] for name, status in statuses.items()))
    small_paragraph(document, f"Auditor {__version__} · deterministic rule version {VERSION} · Gitleaks 8.30.1 · detect-secrets 1.5.0 · "
                              "Presidio 2.2.366 (person names in documents only) · DuckDB · offline OSV data.")
    if job.get("references"):
        report_table(document, ("Reference data", "Status"), ([item["name"], item["status"]] for item in job["references"]))
    progress.step("Writing coverage gaps")

    heading(document, marks, "Appendix C · Coverage gaps", 1, "sec-c")
    coverage = Counter(row["status"] for row in job["coverage"])
    members = Counter(row["status"] for row in job.get("members", []))
    report_table(document, ("Inspection", "Filesystem items", "Archive and document members"),
                 ([status, coverage[status], members[status]] for status in ("inspected", "partial", "skipped", "failed")))
    document.add_paragraph(f"Inventory counted {job['total_items']:,} entries and {job['total_bytes']:,} regular-file bytes.")
    deep = job.get("deep_database")
    if deep:
        document.add_paragraph(f"Deep database mode: {deep['restored']} of {deep['candidates']} database(s) restored in disposable containers.")
    gaps = [row for row in [*job["coverage"], *job.get("members", [])] if row["status"] != "inspected"]
    if not gaps:
        document.add_paragraph("No input coverage gaps recorded.")
    else:
        rows = [[" / ".join(filter(None, (row["path"], row["member"]))) or "[root]", row["status"], "; ".join(row["reasons"])]
                for row in gaps]
        report_table(document, ("Location", "Status", "Reason"), rows[:2000])
        if len(rows) > 2000:
            document.add_paragraph(f"{len(rows) - 2000:,} more gaps are listed in the dashboard.")
    if job.get("errors"):
        document.add_heading("Audit errors", 2)
        for error in job["errors"]:
            document.add_paragraph(error, style="List Bullet")

    progress.step("Writing timings")
    heading(document, marks, "Appendix D · Timings", 1, "sec-d")
    report_table(document, ("Phase", "Seconds"),
                 ([name.title(), f"{duration:.2f}"] for name, duration in job["durations"].items() if name != "report"))
    document.add_paragraph(f"Report assembly took {time.monotonic() - assembly_started:.2f} seconds before serialization.")
    return document


def report_bytes(job: dict, detail_limit: int) -> bytes:
    buffer = io.BytesIO()
    report_document(job, detail_limit).save(buffer)
    return buffer.getvalue()


def build_report(job: dict, output: Path, detail_limit: int, on_progress=None) -> str:
    progress = Progress(on_progress)
    document = report_document(job, detail_limit, progress)
    progress.step("Saving the Word file", 0)
    stamp = datetime.fromisoformat(job["started"]).strftime("%Y-%m-%d_%H%M%S")
    name = f"Auditor-{stamp}-{job['id']}.docx"
    descriptor, intermediate = tempfile.mkstemp(prefix=".report-", suffix=".docx", dir=output)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            document.save(stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(intermediate, output / name)
        progress.step("Report saved", progress.total)
    finally:
        Path(intermediate).unlink(missing_ok=True)
    return name
