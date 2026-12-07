"""The "Test pattern" check for custom patterns in Settings.

`check_draft` explains problems in a proposed pattern field by field, including common mistakes that are valid but
match nothing, and warns when the pattern also matches ordinary text. `explain` turns the worker's results (a
plain-text search of Target plus an audit-engine scan of a sample) into counts, the actual matches and plain-language
reasons.
"""

from __future__ import annotations

import re
from collections import Counter

from pydantic import ValidationError

from . import custom_rules, suppress
from .findings import LABELS

TEST_ID = "0" * 24  # the ID a new, unsaved pattern carries during a test
KINDS = {"exact": "Exact values", "format": "Format", "regex": "Regular expression"}
# Document, archive and database formats that a plain-text search cannot read; the audit engine opens them.
DOCUMENT_FILES = ["*.pdf", "*.docx", "*.doc", "*.xlsx", "*.xlsm", "*.xls", "*.pptx", "*.odt", "*.ods", "*.rtf", "*.zip",
                  "*.gz", "*.tgz", "*.tar", "*.7z", "*.jar", "*.eml", "*.msg", "*.sqlite", "*.sqlite3", "*.db",
                  "*.duckdb", "*.parquet", "*.mdb", "*.accdb"]
# Synthetic, ordinary text a useful pattern should not match. A match here means the pattern is too broad.
ORDINARY = (
    ("a year", "Copyright 2024 by the authors"), ("a date", "updated 2024-01-15"), ("a US date", "due 01/15/2024"),
    ("a time", "at 12:30:45"), ("a ZIP code", "Springfield, IL 62704"), ("a phone number", "call 555-010-0199"),
    ("a version number", "version 3.12.1"), ("an IP address", "host 10.0.0.25"), ("a port", "localhost:8080"),
    ("a commit hash", "commit 9f86d081884c7d659a2feaa0c55ad015"), ("a UUID", "id 123e4567-e89b-12d3-a456-426614174000"),
    ("a price", "costs $1,299.00"), ("a count", "total 1500 rows"), ("a line number", "see line 42"),
    ("an ordinary sentence", "The results were reviewed today and everything looks normal."),
    ("code", "for (int i = 0; i < 10; i++) { total += i; }"), ("an HTML tag", '<div class="row">'),
    ("a CSS color", "color: #ff6600;"), ("a file name", "report_2024_final.pdf"),
    ("a web address", "https://www.example.com/index.html"),
)
PLACEHOLDER_RUN = re.compile(r"(9{2,}|0{3,}|X{2,}|x{3,}|N{2,}|n{3,}|D{2,}|A{3,})")
REGEX_IN_FORMAT = re.compile(r"\\[dDwWsSb]|\[[^\]]*\]|[+|^$?]")
REGEX_IN_EXACT = re.compile(r"#{3,}|\\[dDwWsSb]|\[[0-9a-zA-Z]-[0-9a-zA-Z]\]|\.\*|\{\d+(,\d*)?\}")


def quoted(value: str, limit: int = 80) -> str:
    return "“" + (value if len(value) <= limit else value[:limit] + "…") + "”"


def suggest_format(mask: str) -> str:
    """A format with placeholder runs such as 999 or NNN turned into # tokens, and XXX into *."""
    def token(match: re.Match) -> str:
        run = match[1]
        return ("*" if run[0] in "Xx" else "@" if run[0] == "A" else "#") * len(run)
    return PLACEHOLDER_RUN.sub(token, mask)


def describe_format(mask: str) -> str:
    """A format in words, such as “MRN-”, then 7 digits."""
    words = {"#": ("digit", "digits"), "@": ("letter", "letters"), "*": ("letter or digit", "letters or digits")}
    parts: list[list] = []  # [kind, text or token, count text]
    index = 0
    while index < len(mask):
        character = mask[index]
        if character == "\\" and index + 1 < len(mask):
            character, literal = mask[index + 1], True
            index += 2
        elif character == "{" and parts and parts[-1][0] == "token":
            end = mask.find("}", index)
            low, _, high = mask[index + 1:end].partition(",")
            parts[-1][2] = f"{low} to {high}" if high else low
            parts[-1][3] = True
            index = end + 1
            continue
        else:
            literal = character not in words and not character.isspace()
            index += 1
        if character.isspace() and not literal:
            if not parts or parts[-1][0] != "space":
                parts.append(["space", " ", "", False])
        elif literal:
            if parts and parts[-1][0] == "text":
                parts[-1][1] += character
            else:
                parts.append(["text", character, "", False])
        elif parts and parts[-1][0] == "token" and parts[-1][1] == character and not parts[-1][3]:
            parts[-1][2] = str(int(parts[-1][2]) + 1)
        else:
            parts.append(["token", character, "1", False])
    described = []
    for kind, value, count, _ in parts:
        if kind == "text":
            described.append(quoted(value))
        elif kind == "space":
            described.append("spaces")
        else:
            singular, plural = words[value]
            described.append(f"{count} {singular if count == '1' else plural}")
    return ", then ".join(described)


def check_draft(draft: dict) -> tuple[custom_rules.CustomPatternInput | None, list[str], list[str], list[str]]:
    """Validate a proposed custom pattern. Returns (validated pattern or None, problems, warnings, notes)."""
    problems, warnings, notes = [], [], []
    name = " ".join(str(draft.get("name") or "").split())
    kind = str(draft.get("kind") or "")
    raw_values = [str(value) for value in draft.get("values") or []]
    values = [" ".join(value.split()) for value in raw_values if value.strip()]
    pattern = str(draft.get("pattern") or "")
    case_sensitive = bool(draft.get("case_sensitive"))
    if not name:
        warnings.append("Name: enter a name before saving; it labels the findings, for example “Clinic MRN”. "
                        "The test runs without one.")
    elif len(name) > 80:
        problems.append("Name: use at most 80 characters.")
    if kind not in KINDS:
        problems.append("Type: choose Exact values, Format or Regular expression.")
        return None, problems, warnings, notes
    if kind == "exact":
        if not values:
            problems.append("Values: enter at least one value, one per line. Grey text in an empty box is only an "
                            "example and is not tested.")
        short = [value for value in values if len(value) < 2]
        if short:
            problems.append(f"Values: each value needs at least two characters ({', '.join(map(quoted, short[:5]))}).")
        long = [value for value in values if len(value) > 200]
        if long:
            problems.append(f"Values: each value can be at most 200 characters ({quoted(long[0], 40)} is longer).")
        if len(values) > 500:
            problems.append("Values: a pattern holds at most 500 values. Split them into several patterns.")
        if len({value.casefold() for value in values}) < len(values):
            notes.append("Values: some values repeat (letter case is ignored); each is kept once.")
        tiny = [value for value in values if 2 <= len(value) <= 3]
        if tiny:
            warnings.append(f"Values: {', '.join(map(quoted, tiny[:5]))} {'is' if len(tiny) == 1 else 'are'} very short "
                            "and will match wherever it stands alone as a word, which can mean many false matches.")
        wild = [value for value in values if REGEX_IN_EXACT.search(value)]
        if wild:
            warnings.append(f"Values: exact values are literal, so {quoted(wild[0])} finds only that exact text. "
                            "To use # for a digit choose Format; for regular expression syntax choose Regular expression.")
        if any(" " in value for value in values):
            notes.append("Values: spaces inside a value match any run of spaces or tabs, but a value is matched within "
                         "one line, so a name split across two lines is not found.")
        if values and all(" " not in value for value in values) and not tiny:
            notes.append("Values: a single word is found wherever it stands alone as a word, in any file, including "
                         "code and prose.")
    elif not pattern.strip():
        problems.append(f"{'Format' if kind == 'format' else 'Pattern'}: enter a "
                        f"{'format, such as MRN-#######' if kind == 'format' else 'regular expression'}. Grey text "
                        "in an empty box is only an example and is not tested.")
    elif len(pattern) > 300:
        problems.append("Pattern: use at most 300 characters.")
    elif kind == "format":
        try:
            custom_rules.format_regex(pattern)
            notes.append(f"Format: {quoted(pattern)} finds {describe_format(pattern)}, standing alone (not inside a "
                         "longer word or number).")
        except ValueError as error:
            problems.append(f"Format: {error}")
        runs = PLACEHOLDER_RUN.findall(pattern)
        if runs:
            warnings.append(f"Format: {', '.join(map(quoted, dict.fromkeys(runs)))} {'is' if len(runs) == 1 else 'are'} "
                            "matched literally. In a format only # (digit), @ (letter) and * (letter or digit) stand for "
                            f"other characters. Did you mean {quoted(suggest_format(pattern))}?")
        if REGEX_IN_FORMAT.search(pattern):
            warnings.append("Format: characters such as [ ] + ? | ^ $ and \\d are matched literally in a format "
                            "(\\ makes the next character literal). For regular expression syntax choose Regular "
                            "expression.")
        stripped = re.sub(r"\{\d+(,\d+)?\}", "", pattern.replace("\\#", "").replace("\\@", "").replace("\\*", ""))
        if stripped and set(stripped) <= {"#", " "}:
            warnings.append("Format: a format made only of # matches every standalone number of that length, such as "
                            "years, ZIP codes, phone and order numbers. Add the fixed prefix or separators your "
                            "identifier always has, for example MRN-#######.")
    else:
        if re.search(r"\(\?<?[=!]", pattern):
            problems.append("Pattern: look-ahead and look-behind, such as (?=…) or (?<!…), are not supported (Auditor "
                            "uses RE2 so a pattern cannot stall a scan). Use \\b for word edges, or include the "
                            "surrounding text in the match.")
        if re.search(r"\\[1-9]", pattern):
            problems.append("Pattern: back-references such as \\1 are not supported (RE2). Spell the repeated part out.")
        if "(?>" in pattern or re.search(r"[*+?}]\+", pattern):
            problems.append("Pattern: atomic groups and possessive quantifiers such as (?>…) or a++ are not supported (RE2).")
        if pattern.startswith("^") or pattern.endswith("$"):
            notes.append("Pattern: ^ and $ match at the start and end of each line, because audits read files line "
                         "by line (and table cells one at a time).")
        if pattern.startswith((".*", ".+")) or pattern.endswith((".*", ".+")):
            warnings.append("Pattern: a leading or trailing .* or .+ makes the rest of the line part of every match. "
                            "Match only the identifier itself.")
        if "\\b" not in pattern and not pattern.startswith("^") and not pattern.endswith("$"):
            notes.append("Pattern: without \\b at each end, a regular expression also matches inside longer words or "
                         "numbers. Exact values and formats add these edges automatically.")
        if re.search(r"(?<!\\)\((?!\?)", pattern):
            notes.append("Pattern: the whole match is reported, not a capturing group.")
        if pattern.startswith("(?i)") and not case_sensitive:
            notes.append("Pattern: (?i) is not needed; matching already ignores letter case unless Match letter case "
                         "exactly is ticked.")
    if problems:
        return None, problems, warnings, notes
    body = {key: draft.get(key) for key in ("category", "severity", "verdict") if draft.get(key)}
    try:
        item = custom_rules.CustomPatternInput(name=name[:80] or "Test pattern", kind=kind, values=values,
                                               pattern=pattern if kind != "exact" else None,
                                               case_sensitive=case_sensitive, **body)
    except ValidationError as error:
        for detail in error.errors():
            message = str(detail.get("msg", "invalid value")).removeprefix("Value error, ")
            message = message[:1].lower() + message[1:]
            field = str((detail.get("loc") or ["pattern"])[0])
            label = {"category": "Category", "severity": "Severity", "verdict": "Verdict"}.get(field, "Pattern")
            problems.append(f"{label}: {message}")
        return None, problems, warnings, notes
    compiled = custom_rules.compile_pattern(item)
    ordinary = []
    for label, text in ORDINARY:
        match = compiled.search(text)
        if match is not None and (match[1] or "").strip():
            ordinary.append(f"{quoted(match[1].strip(), 40)} ({label})")
    if ordinary:
        warnings.append("The pattern also matches ordinary text, which can flood an audit with false findings: "
                        + ", ".join(ordinary[:6]) + ". Make it more specific, for example with a fixed prefix, "
                        "separators or an exact length.")
    return item, problems, warnings, notes


def explain(item: custom_rules.CustomPatternInput, sample: dict, existing: list[dict], pattern_id: str
            ) -> tuple[dict, list[str], list[str], list[str]]:
    """Counts, actual matches and reasons from a pattern test sample. Returns (counts, problems, warnings, notes)."""
    problems, warnings, notes = [], [], []
    search = sample.get("pattern_search") or {}
    findings = [row for row in sample.get("findings", []) if isinstance(row, dict) and row.get("rule") and row.get("path")]
    mine = [row for row in findings if row["rule"] == custom_rules.RULE and row.get("custom_id") == pattern_id]
    builtin = [row for row in findings if row["rule"] != custom_rules.RULE]
    by_value: dict[tuple[str, str], set[str]] = {}
    for row in builtin:
        for entry in row.get("values") or []:
            by_value.setdefault((row["path"], entry["value"].strip().casefold()), set()).add(
                LABELS.get(row["rule"], row["rule"]))
    rules = [rule for rule in existing if rule.get("enabled", True) is not False]
    audit, overlap_types, overlaps, hidden = [], Counter(), 0, 0
    for row in mine:
        values = [entry["value"] for entry in row.get("values") or []]
        also = sorted({kind for value in values for kind in by_value.get((row["path"], value.strip().casefold()), ())})
        is_hidden = any(suppress.matches(rule, row) for rule in rules)
        hidden += is_hidden
        if also:
            overlaps += 1
            overlap_types.update(also)
        audit.append({"path": row["path"] + (" / " + row["member"] if row.get("member") else ""), "line": row.get("line"),
                      "values": values, "distinct": row.get("distinct") or len(values), "verdict": row.get("verdict") or "",
                      "hidden": is_hidden, "also_reported_as": also})
    plain = {row["path"] for row in mine}
    raw_files = set(search.get("files") or [example["path"] for example in search.get("examples", [])])
    counts = {"target_files": sample.get("files", 0), "searched_files": search.get("searched", 0),
              "search_complete": bool(search.get("complete", True)), "files_with_matches": search.get("files_with_matches", 0),
              "matches": search.get("matches", 0), "binary_files": search.get("binary_files", 0),
              "scanned_files": sample.get("scanned", 0), "skipped_files": sample.get("skipped", 0),
              "audit_findings": len(mine), "hidden_by_rules": hidden,
              "values": search.get("values", []), "examples": search.get("examples", []), "audit": audit[:30]}
    if not counts["target_files"]:
        notes.append("Target is empty, so the pattern was checked for syntax only. Stage files in Target and test "
                     "again to see what it matches.")
        return counts, problems, warnings, notes
    searched = counts["searched_files"]
    if not counts["search_complete"]:
        notes.append(f"The text search stopped after {searched:,} of {counts['target_files']:,} files to keep the test "
                     "quick, so the counts are a minimum. A full audit reads every file.")
    if not counts["matches"] and not mine:
        message = f"No match in the text of the {searched:,} files searched or in the {counts['scanned_files']:,} files scanned."
        if search.get("case_insensitive_files"):
            message += (f" It would match in {search['case_insensitive_files']:,} file(s) if letter case were ignored: "
                        "untick Match letter case exactly, or fix the letter case.")
        elif item.kind == "exact":
            message += (" Check the spelling. Each value must appear as a whole word or phrase: “Example” does not "
                        "match inside “Examples”.")
        elif item.kind == "format":
            message += (" Check the separators and length: a format matches only the characters you typed, so "
                        "MRN-####### finds MRN-0012345 but not MRN 0012345, MRN0012345 or MRN-00123456.")
        else:
            message += " Copy one line that should match from a file and check the expression against it piece by piece."
        warnings.append(message)
        if counts["binary_files"]:
            notes.append(f"{counts['binary_files']:,} file(s) are documents, archives or other binary formats that the "
                         "text search cannot read; the audit engine opened those that fit in the sample.")
        return counts, problems, warnings, notes
    if counts["matches"]:
        distinct = len(counts["values"])
        if searched and counts["files_with_matches"] > max(20, searched // 4):
            warnings.append(f"The pattern matches in {counts['files_with_matches']:,} of {searched:,} files, which is "
                            "very broad. Check the matches below for ordinary text and make it more specific if needed.")
        if distinct >= 60 and item.kind == "exact":
            notes.append("Only the 60 most frequent values are listed.")
    scanned = set(sample.get("scanned_paths") or [])
    scanned_raw = sorted(path for path in raw_files if path in scanned and path not in plain)
    if scanned_raw:
        warnings.append(f"The text search matched in {len(scanned_raw):,} scanned file(s) where the audit engine reported "
                        f"no match, for example {scanned_raw[0]}. Audits read some formats differently (for example "
                        "JSON values, table cells or minified files split into parts) and skip some files, so audits "
                        "will not report those matches.")
    extra = [row for row in audit if row["path"].split(" / ")[0] not in raw_files]
    if extra:
        notes.append(f"The audit scan also found matches in {len(extra):,} file(s) the text search cannot read, such as "
                     f"documents and archives, for example {extra[0]['path']}: {', '.join(map(quoted, extra[0]['values'][:3]))}.")
    if overlaps:
        kinds = ", ".join(name for name, _ in overlap_types.most_common(3))
        notes.append(f"In {overlaps:,} file(s), matched values are also reported by built-in checks ({kinds}), so audits "
                     "will show those values twice.")
    if hidden:
        notes.append(f"{hidden:,} of the audit findings would be hidden by your existing false-positive rules.")
    notes.append(f"Each match is reported as {item.category}, severity {item.severity}, verdict "
                 f"{'Real' if item.verdict == 'real' else 'Needs review'}, under the name “{item.name}”.")
    return counts, problems, warnings, notes


def summary(status: str, counts: dict | None) -> str:
    if status == "error":
        return "The pattern has problems to fix before it can be saved."
    if not counts or not counts.get("target_files"):
        return "The pattern is valid." + (" Check the warnings before saving." if status == "warning" else "")
    if counts["matches"] or counts["audit_findings"]:
        text = (f"The pattern matches {counts['matches']:,} time(s) in {counts['files_with_matches']:,} of "
                f"{counts['searched_files']:,} files searched, with {len(counts['values']):,} distinct value(s)")
        if counts["audit_findings"]:
            text += f"; the audit engine confirmed it in {counts['audit_findings']:,} of {counts['scanned_files']:,} scanned files"
        return text + "." + (" Check the warnings before saving." if status == "warning" else "")
    return "The pattern is valid but matches nothing in Target. See why below."
