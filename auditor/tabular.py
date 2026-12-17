"""Row-level analysis of tables: CSV/TSV, spreadsheets, SQL dumps, SQLite, DuckDB and database rows.

One finding per table column, with real, placeholder and invalid counts. PHI needs a person identifier and
health information in the same row.
"""

from __future__ import annotations

import re
from collections import Counter

from . import placeholder as ph
from .detect import (IDENTIFIER_COLUMNS, SSN_PATTERN, STRONG_IDENTIFIERS, TITLES, care_account, column_type, health_column,
                     judge_column_value, mask, opaque)
from .placeholder import NOT_SENSITIVE, PLACEHOLDER, REAL, REVIEW, Judgment

PLACEHOLDER_HEALTH = re.compile(r"(?i)^(?:|none|null|nan|n/?a|na|unknown|test|example|sample|fake|dummy|tbd|-|0)$")
CONTACT_ONLY = {"email-address", "phone-number", "postal-address"}
# Work-attribution columns name who edited a record; their addresses are not personal data about a data subject.
ATTRIBUTION = re.compile(r"(?i)(?:created|updated|modified|changed|edited|deleted|approved|reviewed|assigned|submitted|uploaded|status_?set|set)_?by|"
                         r"^(?:author|owner|reviewer|approver|assignee|maintainer|editor|committer|creator|modifier|last_?modified_?by)s?$")


class Column:
    __slots__ = ("index", "header", "kind", "label", "verdicts", "reasons", "seen", "distinct", "refs", "samples",
                 "examples", "lines", "values", "real_rows", "phi_rows", "populated", "cache")

    def __init__(self, index: int, header: str, kind: str, label: str):
        self.index, self.header, self.kind, self.label = index, header, kind, label
        self.verdicts: Counter = Counter()
        self.reasons: Counter = Counter()
        self.seen: set[int] = set()
        self.distinct = 0
        self.refs: list[str] = []
        self.samples: list[tuple[str, str]] = []
        self.examples: list[str] = []
        self.lines: list[int] = []
        self.values: list[str] = []
        self.real_rows = 0
        self.phi_rows = 0
        self.populated = 0
        self.cache: dict[str, Judgment] = {}


class TableScan:
    def __init__(self, obs, name: str, headers: list, *, qualified: bool = False):
        self.obs = obs
        self.name = name
        self.headers = [str(h) if h is not None else "" for h in headers]
        self.qualified = qualified or bool(name)
        self.columns: dict[int, Column] = {}
        self.health = [index for index, header in enumerate(self.headers) if health_column(header)]
        self.accounts = {i for i, header in enumerate(self.headers) if care_account(header)}
        self.text_columns: set[int] = set()
        for index, header in enumerate(self.headers):
            kind = "member-id" if index in self.accounts else column_type(header)
            if kind in IDENTIFIER_COLUMNS:
                self.columns[index] = Column(index, header, kind, self.label(header))
            elif ph.SECRET_WORD.search(header) and ph.secret_key_name(re.sub(r"\W+", "_", header.strip())):
                self.columns[index] = Column(index, header, "credential-column", self.label(header))
        self.cell_hits: dict[tuple[int, str], Column] = {}
        self.rows = 0

    def label(self, header: str) -> str:
        header = header.strip() or "unnamed"
        return f"{self.name}.{header}" if self.qualified and self.name else header

    def judge(self, column: Column, value: str) -> Judgment:
        cached = column.cache.get(value)
        if cached is None:
            if column.kind == "credential-column":
                cached = ph.judge_secret(value, column.header, self.obs.location, role="config")
                if cached.verdict == NOT_SENSITIVE and cached.reason == "template or environment reference":
                    cached = Judgment(NOT_SENSITIVE, "not a credential value")
            else:
                cached = judge_column_value(column.kind, value, self.obs.allowlist)
            if len(column.cache) < 50_000:
                column.cache[value] = cached
        return cached

    def note(self, column: Column, value: str, judgment: Judgment, line: int) -> None:
        column.verdicts[judgment.verdict] += 1
        if judgment.verdict != REAL:
            column.reasons[judgment.reason] += 1
        folded = value.casefold()
        fingerprint = hash(folded)
        if fingerprint not in column.seen:
            if len(column.seen) < 200_000:
                column.seen.add(fingerprint)
            column.distinct += 1
            if len(column.refs) < 50:
                column.refs.append(opaque(self.obs.key, "value", folded))
            if len(column.samples) < 20:
                column.samples.append((value[:300], judgment.verdict))
            if len(column.examples) < 3 and judgment.verdict in {REAL, REVIEW}:
                column.examples.append(mask(column.kind, value))
        if line not in column.lines and (len(column.lines) < 20 and (judgment.verdict in {REAL, REVIEW} or not column.lines)):
            column.lines.append(line)
        if column.kind in {"person-name", "date-of-birth"} and len(column.values) < 500:
            column.values.append(value)

    def row(self, values: list, line: int) -> None:
        self.rows += 1
        candidates = set()
        for index, column in self.columns.items():
            if index >= len(values) or values[index] is None:
                continue
            value = str(values[index]).strip()
            if not value:
                continue
            column.populated += 1
            judgment = self.judge(column, value)
            if judgment.verdict == NOT_SENSITIVE and judgment.reason.startswith("not "):
                column.verdicts["invalid"] += 1
                continue
            self.note(column, value, judgment, line)
            if judgment.verdict in {REAL, REVIEW}:
                column.real_rows += judgment.verdict == REAL or column.kind == "person-name"
                if column.kind != "credential-column":
                    candidates.add(column)
        for index, raw in enumerate(values):
            if index in self.columns or raw is None or isinstance(raw, (int, float, bytes)):
                continue
            value = str(raw)
            if len(value) < 7 or len(value) > 5000:
                continue
            if "@" in value and len(value) <= 254 and not ATTRIBUTION.search(self.headers[index] if index < len(self.headers) else ""):
                for match in ph.EMAIL.finditer(value):
                    self.cell_hit(candidates, index, "email-address", match[0], line)
            if "-" in value and any(c.isdigit() for c in value):
                for match in SSN_PATTERN.finditer(value):
                    self.cell_hit(candidates, index, "ssn", match[1], line)

        # Count only rows containing this particular identifier and populated care context.
        identities = {c.index for c in candidates if c.kind not in CONTACT_ONLY and c.kind != "payment-card"}
        account_pair = not identities.isdisjoint(self.accounts) and not identities.issubset(self.accounts)
        if identities and (account_pair or any(
                i < len(values) and values[i] is not None and not PLACEHOLDER_HEALTH.fullmatch(str(values[i]).strip())
                for i in self.health)):
            for column in candidates:
                column.phi_rows += 1

    def cell_hit(self, candidates: set[Column], index: int, kind: str, value: str, line: int) -> None:
        key = (index, kind)
        column = self.cell_hits.get(key)
        if column is None:
            header = self.headers[index] if index < len(self.headers) else f"column {index + 1}"
            column = self.cell_hits[key] = Column(index, header, kind, self.label(header))
        column.populated += 1
        if kind == "ssn":
            judgment = ph.judge_ssn(value, bool(ph.SSN_LABEL.search(column.header)), self.obs.location)
        else:
            judgment = ph.judge_email(value, self.obs.allowlist)
        self.note(column, value, judgment, line)
        if judgment.verdict in {REAL, REVIEW}:
            candidates.add(column)
        if judgment.verdict == REAL:
            column.real_rows += 1

    def finish(self, count: int, total: int | None = None) -> None:
        strong_real = {index for index, column in self.columns.items()
                       if column.kind in STRONG_IDENTIFIERS and column.verdicts[REAL] > 0}
        names_real = False
        for index, column in self.columns.items():
            if column.kind == "person-name":
                bare = re.sub(r"[^a-z]", "", column.header.casefold()) == "name"
                strong_columns = any(other.kind in STRONG_IDENTIFIERS and other.verdicts[REAL] for other in self.columns.values())
                if bare and not strong_columns and not person_like(column.values):
                    column.verdicts.clear()
                    continue
                verdict = ph.judge_name_column(column.values)
                column.reasons[verdict.reason] += 0
                if verdict.verdict == REAL:
                    names_real = True
        for column in [*self.columns.values(), *self.cell_hits.values()]:
            self.emit(column, strong_real, names_real, count, total)

    def emit(self, column: Column, strong_real: set[int], names_real: bool, count: int, total: int | None) -> None:
        judged = column.verdicts[REAL] + column.verdicts[REVIEW] + column.verdicts[PLACEHOLDER] + column.verdicts[NOT_SENSITIVE]
        if judged == 0:
            return
        real, review, placeholder = column.verdicts[REAL], column.verdicts[REVIEW], column.verdicts[PLACEHOLDER]
        reason = ""
        if column.kind == "person-name":
            judgment = ph.judge_name_column(column.values)
            reason = judgment.reason
            if judgment.verdict == REAL:
                others = {index for index in strong_real if index != column.index}
                verdict = REAL if others else REVIEW
                if verdict == REVIEW:
                    reason = "real-looking names without another validated identifier in the table"
            else:
                verdict = judgment.verdict
            real = column.real_rows if verdict == REAL else 0
        elif column.kind == "date-of-birth":
            judgment = ph.judge_dob_column(column.values)
            verdict, reason = (judgment.verdict, judgment.reason) if judgment.verdict != REAL else (
                REAL if real >= max(1, (real + placeholder) // 2) else REVIEW, "plausible dates of birth")
        elif real and real * 2 >= real + placeholder:
            verdict, reason = REAL, f"{real:,} real-looking value(s)"
        elif real or review:
            verdict = REVIEW
            reason = "mixed real-looking and placeholder values" if real else (column.reasons.most_common(1)[0][0] if column.reasons else "uncertain values")
        elif placeholder:
            verdict = PLACEHOLDER
            reason = column.reasons.most_common(1)[0][0] if column.reasons else "placeholder values"
        else:
            verdict, reason = NOT_SENSITIVE, column.reasons.most_common(1)[0][0] if column.reasons else "not sensitive"
        if column.kind == "credential-column":
            group = self.obs.add_aggregate(
                "Secrets", "credential-column", verdict if verdict != REAL or real else REVIEW, reason, column=column.label,
                counts={"occurrences": column.populated, "distinct": column.distinct, REAL: real, REVIEW: review,
                        PLACEHOLDER: placeholder, NOT_SENSITIVE: column.verdicts[NOT_SENSITIVE], "rows": real},
                examples=[mask("credential-assignment", v) for v, vd in column.samples if vd in {REAL, REVIEW}][:3],
                refs=column.refs, lines=column.lines, severity="critical" if real >= 1000 else "high",
                rationale=f"Credential values stored in {column.label}: {column.populated:,} populated rows; {real:,} real-looking; {placeholder:,} placeholders",
                samples=column.samples, reasons=dict(column.reasons))
            return
        phi = column.phi_rows > 0 and column.kind != "payment-card" and (
            column.kind not in CONTACT_ONLY or names_real)
        category = "PHI" if phi else "PII"
        contact_only = column.kind in CONTACT_ONLY and not (names_real or strong_real)
        severity = "medium" if contact_only else "high"
        if column.kind == "email-address" and self.obs.role != "data":
            severity = "low"
        title = TITLES.get(column.kind, column.kind)
        rows = column.real_rows if verdict == REAL else 0
        rationale = (f"{title} in {column.label}: {column.populated:,} populated rows; {real:,} real-looking; "
                     f"{placeholder:,} placeholders; {column.verdicts['invalid']:,} invalid")
        if phi:
            rationale += f"; {column.phi_rows:,} rows pair a person identifier with health information"
        if total and total > count:
            rationale += f"; first {count:,} of {total:,} rows read"
        group = self.obs.add_aggregate(
            category, column.kind, verdict, reason, column=column.label,
            counts={"occurrences": column.populated, "distinct": column.distinct, REAL: real, REVIEW: review,
                    PLACEHOLDER: placeholder, NOT_SENSITIVE: column.verdicts[NOT_SENSITIVE],
                    "invalid": column.verdicts["invalid"], "rows": rows, "phi_rows": column.phi_rows if phi else 0},
            examples=column.examples, refs=column.refs, lines=column.lines, severity=severity, rationale=rationale,
            samples=column.samples, reasons=dict(column.reasons))
        group["records"] = max(group.get("records") or 0, count)
        if contact_only:
            group["contact_only"] = True


def person_like(values: list[str]) -> bool:
    """A bare "name" column holds people only when values look like personal names."""
    cleaned = [v.strip() for v in values if v and v.strip()]
    if len(cleaned) < 3:
        return False
    first, _ = ph.faker_names()
    shaped = sum(bool(re.fullmatch(r"[A-Z][a-z'\-]+(?:,)?(?: [A-Z][a-z'\-.]*){1,3}", v)) for v in cleaned)
    known = sum((v.replace(",", " ").split() or [""])[0].casefold() in first or
                (v.split(",")[-1].strip().split() or [""])[0].casefold() in first for v in cleaned)
    return shaped / len(cleaned) >= 0.6 and known / len(cleaned) >= 0.3
