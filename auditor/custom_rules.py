"""Operator-defined custom patterns: exact values (such as names) and identifier formats (such as an MRN layout).

Patterns are stored in ``state/custom-patterns.json`` (owner-only, never published) and run on every extracted
part of every file, including source code, HTML and configuration. The offline worker reads the file by path; the
values never travel on a command line, so they cannot reach the systemd journal. Matching uses RE2, which runs in
linear time, so an operator pattern cannot stall a scan.
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal

import re2
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .config import Paths, read_json, write_json

FILE = "custom-patterns.json"
RULE = "custom-pattern"
LIMIT = 100
VALUE_LIMIT = 2000
EDGE_BEFORE = r"(?:^|[^A-Za-z0-9])"
EDGE_AFTER = r"(?:[^A-Za-z0-9]|$)"
OPTIONS = re2.Options()
OPTIONS.log_errors = False  # an invalid operator pattern must not be echoed to the journal
OPTIONS.max_mem = 64 << 20
SAMPLE_TEXTS = ("", " ", "a", "1", "-", "the", "0", "x1")

PatternKind = Literal["exact", "format", "regex"]
PatternValue = Annotated[str, Field(min_length=2, max_length=200)]


class CustomPatternInput(BaseModel):
    """Fields the operator edits."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=80, description="Label shown on findings, such as \"Clinic MRN\".",
                      examples=["Clinic MRN"])
    kind: PatternKind = Field(description="exact: a list of literal values such as full names. format: a mask where "
                                          "# is a digit, @ is a letter, * is a letter or digit, {n} or {n,m} repeats "
                                          "the previous token and \\ escapes the next character. regex: an RE2 "
                                          "regular expression for advanced cases.", examples=["format"])
    values: list[PatternValue] = Field(default_factory=list, max_length=500,
                                       description="Exact values to find, for kind exact. Whitespace inside a value "
                                                   "matches any run of spaces or line breaks.",
                                       examples=[["Jane Q Example"]])
    pattern: str | None = Field(default=None, max_length=300,
                                description="The format mask or regular expression, for kinds format and regex.",
                                examples=["MRN-#######"])
    category: Literal["PHI", "PII", "Secrets", "Security"] = Field(default="PHI", description="Finding category.")
    severity: Literal["critical", "high", "medium", "low"] = Field(default="high", description="Finding severity.")
    verdict: Literal["real", "review"] = Field(default="real", description="Verdict for each match: Real or Needs review.")
    case_sensitive: bool = Field(default=False, description="Match letters with exact case.")
    enabled: bool = Field(default=True, description="Whether new audits run this pattern.")

    @model_validator(mode="after")
    def check(self):
        self.name = " ".join(self.name.split())
        if not self.name:
            raise ValueError("Enter a name for the pattern.")
        if self.kind == "exact":
            cleaned = []
            for value in self.values:
                value = " ".join(value.split())
                if len(value) < 2:
                    raise ValueError("Each exact value needs at least two characters.")
                if value.casefold() not in {item.casefold() for item in cleaned}:
                    cleaned.append(value)
            if not cleaned:
                raise ValueError("Enter at least one exact value.")
            self.values = cleaned
            self.pattern = None
        else:
            if not self.pattern or not self.pattern.strip():
                raise ValueError("Enter a format or regular expression.")
            self.values = []
        compile_pattern(self)
        return self


class CustomPattern(CustomPatternInput):
    """A stored pattern."""

    id: str = Field(pattern=r"^[a-f0-9]{24}$", description="Pattern ID.")
    created: str = Field(description="Creation time in ISO 8601.")


class CustomPatterns(BaseModel):
    items: list[CustomPattern] = Field(description="Stored custom patterns, oldest first.")


class CustomPatternDraft(BaseModel):
    """A proposed pattern as typed in the form. Checked loosely so Test pattern can explain every problem."""

    name: str = Field(default="", max_length=1000, description="Label for findings; may be empty while testing.",
                      examples=["Clinic MRN"])
    kind: str = Field(default="exact", max_length=20, description="exact, format or regex.", examples=["format"])
    values: list[Annotated[str, Field(max_length=4000)]] = Field(default_factory=list, max_length=2000,
                                                                description="Exact values, for kind exact.")
    pattern: str | None = Field(default=None, max_length=2000, description="Format mask or regular expression.",
                                examples=["MRN-#######"])
    category: Literal["PHI", "PII", "Secrets", "Security"] = Field(default="PHI", description="Finding category.")
    severity: Literal["critical", "high", "medium", "low"] = Field(default="high", description="Finding severity.")
    verdict: Literal["real", "review"] = Field(default="real", description="Verdict for each match.")
    case_sensitive: bool = Field(default=False, description="Match letters with exact case.")
    enabled: bool = Field(default=True, description="Ignored by the test; the pattern is always tried.")
    pattern_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{24}$",
                                   description="ID of the saved pattern being edited, so existing false-positive rules "
                                               "for it are applied to the test results.")


class PatternTestValue(BaseModel):
    value: str = Field(description="A matched value exactly as found in Target (shown only to the operator; never stored).",
                       examples=["MRN-0012345"])
    count: int = Field(description="Matches of this value in the files searched.")
    files: int = Field(description="Files that contain it.")


class PatternTestExample(BaseModel):
    path: str = Field(description="Relative path of the file inside Target.")
    line: int = Field(description="Line number of the match.")
    value: str = Field(description="The matched value exactly as found.", examples=["MRN-0012345"])
    text: str = Field(description="The line around the match, trimmed to about 220 characters.")
    start: int = Field(description="Offset in text where the match starts.")
    end: int = Field(description="Offset in text where the match ends.")


class PatternTestAudit(BaseModel):
    path: str = Field(description="Relative path (and member) the audit engine reported a match in.")
    line: int | None = Field(default=None, description="First line of the finding, when known.")
    values: list[str] = Field(description="Up to 10 matched values in that file, exactly as found.")
    distinct: int = Field(description="Distinct matched values in that file.")
    verdict: str = Field(description="Verdict the finding gets.")
    hidden: bool = Field(description="True when an existing false-positive rule would hide it.")
    also_reported_as: list[str] = Field(description="Built-in finding types that report the same value in that file.")


class PatternTestSample(BaseModel):
    target_files: int = Field(description="Files in Target.")
    searched_files: int = Field(description="Files whose text was searched.")
    search_complete: bool = Field(description="False when the text search stopped early to keep the test quick.")
    files_with_matches: int = Field(description="Searched files with at least one match.")
    matches: int = Field(description="Matches found by the text search.")
    binary_files: int = Field(description="Searched files that are documents, archives or binary, which only the audit engine reads.")
    scanned_files: int = Field(description="Files the audit engine scanned for the test (at most 200), matching files first.")
    skipped_files: int = Field(description="Files skipped to keep the test quick.")
    audit_findings: int = Field(description="Scanned files where the audit engine reported the pattern.")
    hidden_by_rules: int = Field(description="Of those, findings existing false-positive rules would hide.")
    values: list[PatternTestValue] = Field(description="Up to 60 distinct matched values, most frequent first.")
    examples: list[PatternTestExample] = Field(description="Up to 40 matches with their line, at most 3 per file.")
    audit: list[PatternTestAudit] = Field(description="Up to 30 findings the audit engine reported in the scanned files.")


class CustomPatternTestResult(BaseModel):
    status: Literal["ok", "warning", "error"] = Field(description="error: fix before saving. warning: valid, but check the warnings. ok: works as intended.")
    summary: str = Field(description="One-sentence result.")
    problems: list[str] = Field(description="Problems that stop the pattern from being saved, with how to fix them.")
    warnings: list[str] = Field(description="Reasons the pattern may not work as intended.")
    notes: list[str] = Field(description="Other things to know about the pattern or the test.")
    sample: PatternTestSample | None = Field(default=None, description="What the pattern matches in Target, when it was checked.")


def format_regex(mask: str) -> str:
    """Translate a format mask into a regular expression."""
    tokens: list[str] = []
    index = 0
    while index < len(mask):
        character = mask[index]
        if character == "\\":
            if index + 1 >= len(mask):
                raise ValueError("The format ends with an unfinished \\ escape.")
            tokens.append(re.escape(mask[index + 1]))
            index += 2
            continue
        if character == "{":
            end = mask.find("}", index)
            repeat = mask[index + 1:end] if end > index else ""
            if not tokens or not re.fullmatch(r"\d{1,2}(?:,\d{1,2})?", repeat):
                raise ValueError("Use {n} or {n,m} right after a token, for example #{6} or #{6,8}.")
            low, _, high = repeat.partition(",")
            if high and int(high) < int(low):
                raise ValueError("In {n,m}, m must be at least n.")
            tokens[-1] = f"(?:{tokens[-1]}){{{repeat}}}"
            index = end + 1
            continue
        if character == "#":
            tokens.append("[0-9]")
        elif character == "@":
            tokens.append("[A-Za-z]")
        elif character == "*":
            tokens.append("[A-Za-z0-9]")
        elif character.isspace():
            tokens.append(r"\s+")
        else:
            tokens.append(re.escape(character))
        index += 1
    if not tokens:
        raise ValueError("Enter a format.")
    return "".join(tokens)


def body_regex(item: CustomPatternInput) -> str:
    if item.kind == "exact":
        values = sorted(item.values, key=len, reverse=True)
        return "|".join(r"\s+".join(re.escape(word) for word in value.split()) for value in values)
    if item.kind == "format":
        return format_regex(item.pattern or "")
    return item.pattern or ""


def compile_pattern(item: CustomPatternInput):
    body = body_regex(item)
    flags = "" if item.case_sensitive else "(?i)"
    # Formats and exact values must stand alone: "MRN-1234567" should not match inside "XMRN-12345678".
    expression = f"{flags}{EDGE_BEFORE}({body}){EDGE_AFTER}" if item.kind != "regex" else f"{flags}({body})"
    try:
        compiled = re2.compile(expression, options=OPTIONS)
    except Exception as error:  # noqa: BLE001 - RE2 bindings raise their own error types
        detail = error.args[0] if error.args else ""
        detail = detail.decode("utf-8", "replace") if isinstance(detail, bytes) else str(detail)
        detail = detail.split(":", 1)[0] if detail else "check brackets and escapes"
        raise ValueError(f"The pattern is not valid ({detail}).") from None
    for sample in SAMPLE_TEXTS:
        match = compiled.search(sample)
        if match is not None and len(match[1] or "") < 2:
            raise ValueError("The pattern matches empty or one-character text. Make it more specific.")
    return compiled


def load(paths: Paths) -> list[CustomPattern]:
    data = read_json(paths.state / FILE, [])
    items = []
    for raw in data if isinstance(data, list) else []:
        try:
            items.append(CustomPattern.model_validate(raw))
        except ValueError:
            continue
    return items


def save(paths: Paths, items: list[CustomPattern]) -> None:
    if len(items) > LIMIT:
        raise ValueError(f"Auditor keeps at most {LIMIT} custom patterns.")
    if sum(len(item.values) for item in items) > VALUE_LIMIT:
        raise ValueError(f"Auditor keeps at most {VALUE_LIMIT} exact values across all patterns.")
    paths.prepare()
    write_json(paths.state / FILE, [item.model_dump() for item in items])


def create(paths: Paths, body: CustomPatternInput) -> CustomPattern:
    item = CustomPattern(**body.model_dump(), id=secrets.token_hex(12),
                         created=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    save(paths, [*load(paths), item])
    return item


def replace(paths: Paths, pattern_id: str, body: CustomPatternInput) -> CustomPattern | None:
    items = load(paths)
    for index, item in enumerate(items):
        if item.id == pattern_id:
            items[index] = CustomPattern(**body.model_dump(), id=item.id, created=item.created)
            save(paths, items)
            return items[index]
    return None


def delete(paths: Paths, pattern_id: str) -> bool:
    items = load(paths)
    kept = [item for item in items if item.id != pattern_id]
    if len(kept) == len(items):
        return False
    save(paths, kept)
    return True


class Matcher:
    """Compiled enabled patterns, used inside the offline worker."""

    def __init__(self, items: list[CustomPattern]):
        self.items = [(item, compile_pattern(item)) for item in items if item.enabled]

    def __bool__(self) -> bool:
        return bool(self.items)

    def find(self, text: str):
        """Yield (pattern, value) for each match in one line or cell."""
        for item, compiled in self.items:
            for match in compiled.finditer(text):
                value = match[1]
                if value and value.strip():
                    yield item, value.strip()


def matcher_from_file(path: Path | None) -> Matcher | None:
    if path is None:
        return None
    data = read_json(path, [])
    items = []
    for raw in data if isinstance(data, list) else []:
        try:
            items.append(CustomPattern.model_validate(raw))
        except ValueError:
            continue
    matcher = Matcher(items)
    return matcher or None


def mask(item: CustomPattern, value: str) -> str:
    words = value.split()
    if item.kind == "exact" and len(words) > 1:
        return " ".join(word[:1] + "***" for word in words[:4])
    if len(value) <= 4:
        return value[:1] + "*" * (len(value) - 1)
    keep = 2 if len(value) < 10 else 3
    return value[:keep] + "*" * min(12, len(value) - keep * 2) + value[-2:]
