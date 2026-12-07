"""Read literal rows from supported SQL dumps without running SQL."""

import re
from dataclasses import dataclass

QUOTED = r"""'(?:''|\\.|[^'\\])*+'|"(?:""|\\.|[^"\\])*+"|`(?:``|[^`])*+`|\[[^\]]*\]"""
COMMENT = r"--[^\r\n]*|\#[^\r\n]*|/\*.*?(?:\*/|\Z)"
STATEMENT = re.compile(
    rf"(?is){QUOTED}|{COMMENT}|(?P<dollar>\$[A-Za-z_0-9]*\$)|"
    r"(?P<create>\bCREATE\s+(?:TEMPORARY\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?)|"
    r"(?P<insert>\b(?:INSERT(?:\s+(?:IGNORE|OR\s+REPLACE))?|REPLACE)\s+INTO\s+)|"
    r"(?P<copy>\bCOPY\s+)"
)
IDENTIFIER = r"""(?:[A-Za-z_][\w$]*|"(?:[^"]|"")*"|`(?:[^`]|``)*`|\[[^\]]+\])"""
TABLE = re.compile(rf"{IDENTIFIER}(?:\s*\.\s*{IDENTIFIER})*\s*")
NAME = re.compile(IDENTIFIER)
DELIMITER = re.compile(rf"(?s){QUOTED}|{COMMENT}|[(),]")
NEXT_TUPLE = re.compile(r"\s*,\s*(?=\()")
VALUES = re.compile(r"\s*VALUES?\s*(?=\()", re.I)
COPY_STDIN = re.compile(r"\s*FROM\s+stdin\b(?P<options>[^;\r\n]*);[ \t]*\r?\n", re.I)
STRING = re.compile(r"""(?is)(?:E|N)?'(?:''|\\.|[^'\\])*+'|"(?:""|\\.|[^"\\])*+" """.strip())
NUMBER = re.compile(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[Ee][+-]?\d+)?")
PATIENT_TABLE = re.compile(r"(?i)(?:^|_)(?:patients?|encounters?|diagnos(?:is|es)|clinical)(?:_|$)")
SCHEMA_CLAUSES = {"constraint", "primary", "foreign", "unique", "key", "index", "check", "exclude", "fulltext", "spatial"}
MAX_GROUP = 128 * 1024


@dataclass(frozen=True)
class SQLRow:
    table: str
    columns: tuple[str, ...]
    values: tuple[str | None, ...]
    line: int
    excerpt: str


def identifier(value: str) -> str:
    if value and value[0] in '"`[':
        return value[1:-1]
    return value


def group(text: str, opening: int) -> tuple[list[str], int] | None:
    if text[opening:opening + 1] != "(":
        return None
    fields = []
    start = opening + 1
    depth = 0
    for token in DELIMITER.finditer(text, start, min(len(text), start + MAX_GROUP)):
        if token[0] == "(":
            depth += 1
        elif token[0] == ")":
            if depth == 0:
                return [*fields, text[start:token.start()].strip()], token.end()
            depth -= 1
        elif token[0] == "," and not depth:
            fields.append(text[start:token.start()].strip())
            start = token.end()
    return None


def column_names(fields: list[str], *, ddl: bool = False) -> tuple[str, ...]:
    names = []
    for field in fields:
        match = NAME.match(field) if ddl else NAME.fullmatch(field)
        if match is None:
            return ()
        if ddl and match[0].casefold() in SCHEMA_CLAUSES:
            continue
        names.append(identifier(match[0]))
    return tuple(names)


def unescape(value: str) -> str:
    escapes = {"t": "\t", "r": "\r", "n": "\n", "b": "\b", "f": "\f", "v": "\v"}
    return re.sub(r"\\([\\trnbfv'\"])", lambda match: escapes.get(match[1], match[1]), value)


def literal(field: str) -> str | None:
    if STRING.fullmatch(field):
        item = field[1:] if field.startswith(("E'", "e'", "N'", "n'")) else field
        return unescape(item[1:-1].replace(item[0] * 2, item[0]))[:4096] or None
    if NUMBER.fullmatch(field) or field.upper() in {"TRUE", "FALSE"}:
        return field[:4096]
    return None


def sql_rows(text: str):
    schemas: dict[tuple[str, ...], tuple[str, ...]] = {}
    cursor = 0
    counted = 0
    line = 1
    while statement := STATEMENT.search(text, cursor):
        cursor = statement.end()
        if statement.lastgroup == "dollar":
            closing = text.find(statement[0], cursor)
            cursor = len(text) if closing < 0 else closing + len(statement[0])
        table_match = TABLE.match(text, cursor) if statement.lastgroup in {"create", "insert", "copy"} else None
        if not table_match:
            continue
        table_parts = tuple(identifier(part[0]) for part in NAME.finditer(table_match[0]))
        key = tuple(part.casefold() for part in table_parts)
        table = table_parts[-1]
        cursor = table_match.end()
        fields = group(text, cursor)
        if statement.lastgroup == "create":
            if fields:
                names, cursor = fields
                schemas[key] = column_names(names, ddl=True)
            continue
        columns = schemas.get(key, ())
        if fields:
            names, cursor = fields
            columns = column_names(names)
        if statement.lastgroup == "copy":
            copy = COPY_STDIN.match(text, cursor)
            if not copy:
                continue
            cursor = copy.end()
            while cursor < len(text):
                end = text.find("\n", cursor)
                end = len(text) if end < 0 else end
                body = text[cursor:end].removesuffix("\r")
                line += text.count("\n", counted, cursor)
                counted, cursor = cursor, end + 1
                if body == r"\.":
                    break
                if not copy["options"].strip() and body and len(body) <= MAX_GROUP:
                    values = tuple(unescape(value)[:4096] if value != r"\N" else None for value in body.split("\t"))
                    yield SQLRow(table, columns, values, line, body[:4096])
            continue
        values_start = VALUES.match(text, cursor)
        if not values_start:
            continue
        cursor = values_start.end()
        while parsed := group(text, cursor):
            values, end = parsed
            line += text.count("\n", counted, cursor)
            counted = cursor
            yield SQLRow(table, columns, tuple(map(literal, values)), line, text[cursor:min(end, cursor + 4096)])
            following = NEXT_TUPLE.match(text, end)
            cursor = following.end() if following else end
            if not following:
                break
