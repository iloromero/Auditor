"""Bounded extraction. Untrusted bytes stay in worker memory or anonymous descriptors."""

from __future__ import annotations

import csv
import ctypes
import gzip
import io
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from defusedxml import ElementTree

from .config import BASE, Limits
from .detect import HEALTH, SENSITIVE_HEADER, column_type, sample_column_value  # noqa: F401  (v1 compatibility)

OFFICE = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}
IMAGES = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp", ".gif"}
ARCHIVE = {".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar", ".tbz2", ".txz"}
HEALTH_EXT = {".hl7", ".edi", ".x12", ".dcm", ".dicom"}


@dataclass
class Content:
    member: str
    kind: str
    text: str = ""
    health: bool = False
    records: int = 0
    headers: list[str] = field(default_factory=list)
    populated: set[int] = field(default_factory=set)
    reason: str = ""
    skipped: bool = False
    samples: dict[int, tuple[int, str]] = field(default_factory=dict)
    samples_only: set[int] = field(default_factory=set)
    tables: list["Table"] = field(default_factory=list)


@dataclass
class Table:
    """A table read row by row. ``rows`` yields (line, values) pairs."""
    name: str
    headers: list[str]
    rows: object
    total: int | None = None


def candidate_test_columns(headers):
    return {i for i, header in enumerate(headers) if SENSITIVE_HEADER.fullmatch(header.strip())}


def exclude_real_values(candidates, headers, values):
    for index in list(candidates):
        value = values.get(index)
        if value and not sample_column_value(headers[index], str(value)):
            candidates.discard(index)


class Bounded(Exception):
    pass


class Budget:
    """Per-compound-input limits and one atomic counter shared by the process pool."""

    def __init__(self, limits: Limits, shared, compressed: int):
        self.limits = limits
        self.shared = shared
        self.left = min(limits.archive_bytes, max(1, compressed) * limits.archive_ratio)
        self.entries = 0

    def entry(self):
        self.entries += 1
        if self.entries > self.limits.archive_entries:
            raise Bounded("Archive entry limit reached")

    def read(self, stream, declared: int | None = None) -> bytes:
        if declared is not None and declared > self.limits.file_bytes:
            raise Bounded("Expanded member exceeds the file byte limit")
        result = bytearray()
        while True:
            with self.shared.get_lock():
                allowance = min(self.left, self.shared.value, self.limits.file_bytes - len(result))
                reserved = min(max(0, allowance), 64 * 1024)
                self.shared.value -= reserved
            if not reserved:
                if declared is not None and len(result) == declared:
                    return bytes(result)
                raise Bounded("Archive expansion, ratio, or global byte limit reached")
            consumed = 0
            try:
                chunk = stream.read(reserved)
                consumed = len(chunk)
            finally:
                with self.shared.get_lock():
                    self.shared.value += reserved - consumed
                self.left -= consumed
            if not chunk:
                return bytes(result)
            result.extend(chunk)
            if len(result) == declared:
                return bytes(result)


def member_name(name: str) -> str:
    slashes = name.replace("\\", "/").rstrip("/")
    while slashes.startswith("./"):
        slashes = slashes[2:]
    parts = slashes.split("/")
    if (len(name) > 2000 or ":" in parts[0] or "\0" in name
            or any(part in ("", ".", "..") for part in parts)):
        raise Bounded("Unsafe archive member path")
    return "/".join(parts)


def memfile(data: bytes = b""):
    stream = os.fdopen(os.memfd_create("auditor-buffer", os.MFD_CLOEXEC), "w+b")
    stream.write(data)
    stream.seek(0)
    return stream


def external(program: str, args: list[str], data: bytes, seconds: int, output_limit: int,
             stderr: bool = False) -> tuple[int, bytes]:
    with memfile(data) as source, memfile() as output, memfile() as errors:
        descriptor = source.fileno()
        argv = [program, *(arg.replace("{input}", f"/proc/self/fd/{descriptor}") for arg in args)]
        process = subprocess.run(argv, stdin=source, stdout=output, stderr=errors if stderr else subprocess.DEVNULL,
                                 pass_fds=(descriptor,), timeout=seconds, cwd=BASE,
                                 env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8",
                                      "OMP_THREAD_LIMIT": "1", "GOMAXPROCS": "2", "GOMEMLIMIT": "256MiB"})
        stream = errors if stderr and process.returncode else output
        stream.seek(0)
        data = stream.read(output_limit + 1)
        if len(data) > output_limit:
            raise Bounded("Parser output byte limit reached")
        return process.returncode, data


def pdf_text(data: bytes, limits: Limits) -> list[bytes]:
    if shutil.which("pdftotext") and shutil.which("pdfinfo"):
        code, info = external("pdfinfo", ["{input}"], data, 15, 128 * 1024, stderr=True)
        if b"incorrect password" in info.lower() or re.search(rb"(?im)^encrypted:\s+yes", info):
            raise Bounded("encrypted, not inspected")
        if not code:
            code, output = external("pdftotext", ["-layout", "{input}", "-"], data, 25, limits.file_bytes)
            if not code and output:
                pages = output.split(b"\f")
                if pages[-1] == b"":
                    pages.pop()
                return pages

    import pdfplumber
    from pdfplumber.utils.exceptions import PdfminerException

    pages = []
    remaining = limits.file_bytes
    try:
        with pdfplumber.open(io.BytesIO(data)) as document:
            if document.doc.encryption:
                raise Bounded("encrypted, not inspected")
            for page in document.pages:
                raw = page.extract_text().encode("utf-8")
                page.close()
                remaining -= len(raw) + 1
                if remaining < 0:
                    raise Bounded("Parser output byte limit reached")
                pages.append(raw)
    except PdfminerException as error:
        raise Bounded("PDF parser failed or document is encrypted") from error
    return pages


def scan_pages(data: bytes) -> set[int] | None:
    """Find scan-sized images even when a PDF page has a text layer."""
    if not shutil.which("pdfimages"):
        return None
    try:
        code, listing = external("pdfimages", ["-list", "{input}"], data, 12, 1024**2)
    except (Bounded, OSError, subprocess.TimeoutExpired):
        return None
    if code:
        return None
    pages = set()
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) >= 5 and fields[2] == b"image":
            try:
                if int(fields[3]) * int(fields[4]) >= 100_000:
                    pages.add(int(fields[0]))
            except ValueError:
                return None
    return pages


def scanned_pdf_page(location: str, data: bytes, page: int, limits: Limits) -> Content:
    for program in ("pdftoppm", "tesseract"):
        if not shutil.which(program):
            return Content(location, "PDF", reason=f"Scanned page needs {program}", skipped=True)
    try:
        code, raster = external("pdftoppm", ["-f", str(page), "-l", str(page), "-singlefile",
                                            "-scale-to", "2400", "-gray", "-png", "{input}"],
                                data, 12, limits.file_bytes)
    except (Bounded, OSError, subprocess.TimeoutExpired):
        code = 1
    if code or not raster:
        return Content(location, "PDF", reason="PDF page rasterization failed", skipped=True)
    return ocr(location, raster, limits)


def pdf_parts(member: str, data: bytes, limits: Limits):
    try:
        pages = pdf_text(data, limits)
    except Bounded as error:
        yield Content(member, "PDF", reason=str(error), skipped=True)
        return
    if not pages:
        yield Content(member, "PDF", reason="PDF contained no extractable pages", skipped=True)
        return
    images = scan_pages(data) if any(raw.strip() for raw in pages) else set()
    for page, raw in enumerate(pages, 1):
        location = f"{member + ' / ' if member else ''}Page {page}"
        if raw.strip():
            text = raw.decode("utf-8", "replace")
            yield Content(location, "PDF", text)
            if images is None or page not in images:
                continue
            # Avoid repeating digital lines when OCR also reads a page header or footer.
            part = scanned_pdf_page(location, data, page, limits)
            original = {" ".join(line.split()) for line in text.splitlines()}
            part.text = "\n".join(line for line in part.text.splitlines() if " ".join(line.split()) not in original)
            yield part
        else:
            yield scanned_pdf_page(location, data, page, limits)
    reason = "PDF attachments and small image regions on text pages were not inspected"
    if images is None:
        reason = "PDF attachments and images on text pages not inspected (pdfimages missing or failed)"
    yield Content(member, "PDF", reason=reason)


def ocr(member: str, data: bytes, limits: Limits) -> Content:
    if not shutil.which("tesseract"):
        return Content(member, "Image OCR", reason="OCR needs Tesseract and English language data", skipped=True)
    try:
        code, output = external("tesseract", ["stdin", "stdout", "-l", "eng"], data, 20, limits.file_bytes)
    except (Bounded, OSError, subprocess.TimeoutExpired):
        return Content(member, "Image OCR", reason="OCR failed or exceeded a limit", skipped=True)
    if code:
        return Content(member, "Image OCR", reason="OCR failed. Check image and Tesseract English data", skipped=True)
    if not output.strip():
        return Content(member, "Image OCR", reason="OCR found no readable text", skipped=True)
    return Content(member, "Image OCR", output.decode("utf-8", "replace"),
                   reason="OCR is approximate and does not inspect image metadata")


def image_parts(member: str, data: bytes, limits: Limits):
    part = ocr(member, data, limits)
    if "\f" not in part.text:
        yield part
        return
    for page, text in enumerate(part.text.split("\f"), 1):
        location = f"{member + ' / ' if member else ''}Page {page}"
        yield Content(location, part.kind, text, skipped=not text.strip(),
                      reason=part.reason if text.strip() else "OCR found no readable text")


ROW_LIMIT = 1_000_000


def sqlite_parts(member: str, data: bytes, limits: Limits):
    if len(data) > limits.file_bytes:
        raise Bounded("SQLite image exceeds the file byte limit")
    # deserialize() copies the image into an isolated in-memory database: a read-only scratch copy.
    database = sqlite3.connect(":memory:")
    try:
        database.deserialize(data)
        database.execute("PRAGMA trusted_schema=OFF")
        database.execute("PRAGMA query_only=ON")
        operations = 0

        def progress():
            nonlocal operations
            operations += 1
            return operations > 5_000_000

        database.set_progress_handler(progress, 1000)
        tables = database.execute(
            "SELECT name, sql FROM sqlite_schema WHERE type = 'table' ORDER BY name"
        ).fetchmany(1001)
        if len(tables) > 1000:
            yield Content(member, "SQLite", reason="SQLite table count limit reached")
        for index, (name, schema) in enumerate(tables[:1000], 1):
            location = f"{member + ' / ' if member else ''}Table {index}"
            if not schema or schema.lstrip().upper().startswith("CREATE VIRTUAL TABLE"):
                yield Content(location, "SQLite", reason="Virtual table not inspected", skipped=True)
                continue
            quoted = '"' + name.replace('"', '""') + '"'
            records = database.execute(f"SELECT count(*) FROM {quoted}").fetchone()[0]
            cursor = database.execute(f"SELECT * FROM {quoted} LIMIT {ROW_LIMIT}")
            headers = [item[0] for item in cursor.description]

            def rows(cursor=cursor):
                for number, row in enumerate(cursor, 2):
                    yield number, [None if isinstance(value, bytes) else value for value in row]

            reason = f"First {ROW_LIMIT:,} of {records:,} rows read" if records > ROW_LIMIT else ""
            yield Content(location, "SQLite", ",".join(headers), False, records, headers, reason=reason,
                          tables=[Table(str(name), headers, rows(), records)])
    finally:
        database.close()


def scratch_directory() -> str:
    """Private scratch: the worker unit mounts a fresh tmpfs on /tmp that is discarded when it stops."""
    import tempfile

    return tempfile.mkdtemp(prefix="auditor-scratch-")


def duckdb_parts(member: str, data: bytes, limits: Limits, wal: bytes | None = None):
    if len(data) > limits.file_bytes * 8:
        raise Bounded("DuckDB image exceeds the database byte limit")
    import duckdb

    directory = scratch_directory()
    path = os.path.join(directory, "copy.duckdb")
    try:
        with open(path, "xb") as stream:
            stream.write(data)
        if wal:
            with open(path + ".wal", "xb") as stream:
                stream.write(wal)
        os.chmod(path, 0o400)
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        if soft != resource.RLIM_INFINITY and (hard == resource.RLIM_INFINITY or hard >= 16 * 1024**3):
            resource.setrlimit(resource.RLIMIT_AS, (16 * 1024**3, hard))
        connection = duckdb.connect(path, read_only=True, config={
            "enable_external_access": False, "threads": 1, "memory_limit": "1GB", "autoload_known_extensions": False,
            "autoinstall_known_extensions": False})
        try:
            tables = connection.execute(
                "SELECT table_schema, table_name FROM information_schema.tables "
                "WHERE table_type = 'BASE TABLE' ORDER BY 1, 2").fetchmany(1001)
            if not tables:
                yield Content(member, "DuckDB", "", records=0)
            for index, (schema, name) in enumerate(tables[:1000], 1):
                location = f"{member + ' / ' if member else ''}Table {index}"
                quoted = '"' + schema.replace('"', '""') + '"."' + name.replace('"', '""') + '"'
                records = connection.execute(f"SELECT count(*) FROM {quoted}").fetchone()[0]
                columns = connection.execute(
                    "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = ? AND table_name = ? "
                    "ORDER BY ordinal_position", [schema, name]).fetchall()
                headers = [column for column, _ in columns]
                selected = ", ".join(
                    ('"' + column.replace('"', '""') + '"') if re.search(r"(?i)char|text|string|uuid|date|time|int|decimal|double|float|bool", kind)
                    else f"NULL AS \"{column.replace(chr(34), chr(34) * 2)}\"" for column, kind in columns) or "*"
                cursor = connection.execute(f"SELECT {selected} FROM {quoted} LIMIT {ROW_LIMIT}")
                batch = cursor.fetchmany(5000)

                def rows(cursor=cursor, batch=batch):
                    number = 1
                    while batch:
                        for row in batch:
                            number += 1
                            yield number, list(row)
                        batch = cursor.fetchmany(5000)

                reason = f"First {ROW_LIMIT:,} of {records:,} rows read" if records > ROW_LIMIT else ""
                yield Content(location, "DuckDB", "", False, records, headers, reason=reason,
                              tables=[Table(f"{schema}.{name}" if schema != "main" else name, headers, rows(), records)])
        finally:
            connection.close()
            if soft != resource.RLIM_INFINITY:
                resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
    finally:
        shutil.rmtree(directory, ignore_errors=True)


PICKLE_STRINGS = {"STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE", "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8"}


def pickle_strings(data: bytes, budget: "Budget") -> tuple[str, str]:
    """Extract string constants with pickletools.genops. Never unpickles: no object is constructed."""
    import bz2
    import lzma
    import pickletools
    import zlib as zlib_module

    stream = data
    for opener, signature in ((lambda raw: zlib_module.decompressobj().decompress(raw, budget.limits.file_bytes), b"x"),
                              (lambda raw: gzip.decompress(raw), b"\x1f\x8b"),
                              (lambda raw: lzma.decompress(raw), b"\xfd7zXZ"),
                              (lambda raw: bz2.decompress(raw), b"BZh")):
        if stream.startswith(signature):
            try:
                stream = opener(stream)[:budget.limits.file_bytes]
            except (OSError, ValueError, EOFError, lzma.LZMAError, zlib_module.error):
                return "", "Compressed serialized object could not be decompressed"
            break
    strings: list[str] = []
    total = 0
    reason = ""
    position = 0
    while position < len(stream) and total < budget.limits.file_bytes:
        index = stream.find(b"\x80", position)
        if index < 0:
            break
        try:
            for opcode, argument, offset in pickletools.genops(io.BytesIO(stream[index:])):
                if opcode.name in PICKLE_STRINGS and isinstance(argument, (str, bytes)):
                    text = argument.decode("utf-8", "replace") if isinstance(argument, bytes) else argument
                    if len(text) >= 3:
                        strings.append(text)
                        total += len(text)
                if opcode.name == "STOP":
                    position = index + (offset or 0) + 1
                    break
            else:
                position = len(stream)
        except (ValueError, IndexError, UnicodeDecodeError, KeyError, EOFError):
            # Raw array bytes follow some joblib frames; resume at the next protocol marker.
            position = index + 1
            continue
        if position <= index:
            position = index + 1
    if not strings:
        reason = "No string constants found in the serialized object"
    return "\n".join(strings), reason


def notebook_parts(member: str, text: str):
    import json as json_module

    try:
        document = json_module.loads(text)
    except (ValueError, RecursionError):
        yield Content(member, "Text", text)
        return
    cells = document.get("cells") if isinstance(document, dict) else None
    if not isinstance(cells, list):
        yield Content(member, "Text", text)
        return
    code: list[str] = []
    outputs: list[str] = []

    def joined(value):
        if isinstance(value, list):
            return "".join(str(item) for item in value)
        return str(value) if value is not None else ""

    for number, cell in enumerate(cells, 1):
        if not isinstance(cell, dict):
            continue
        source = joined(cell.get("source"))
        if cell.get("cell_type") == "code":
            code.append(f"# --- cell {number} ---\n{source}")
        else:
            code.append(f"# --- cell {number} (markdown) ---")
        for output in cell.get("outputs") or []:
            if not isinstance(output, dict):
                continue
            parts = [joined(output.get("text"))]
            data = output.get("data")
            if isinstance(data, dict):
                parts.extend(joined(data.get(kind)) for kind in ("text/plain", "text/html", "text/markdown") if kind in data)
            if output.get("traceback"):
                parts.append(re.sub(r"\x1b\[[0-9;]*m", "", joined(output.get("traceback"))))
            value = "\n".join(part for part in parts if part)
            if value:
                outputs.append(f"--- output of cell {number} ---\n{value}")
    prefix = member + " / " if member else ""
    yield Content(prefix + "Notebook code", "Notebook code", "\n".join(code))
    if outputs:
        yield Content(prefix + "Notebook outputs", "Notebook output", "\n".join(outputs))


def json_records(member: str, text: str, kind_hint: str) -> Content | None:
    """Treat a JSON array of similar objects (or JSON Lines) as a table."""
    import json as json_module

    records = None
    try:
        if kind_hint == "jsonl":
            records = [json_module.loads(line) for line in text.splitlines() if line.strip()][:ROW_LIMIT]
        else:
            value = json_module.loads(text)
            if isinstance(value, dict):
                lists = [item for item in value.values() if isinstance(item, list) and len(item) >= 5]
                value = lists[0] if len(lists) == 1 else value
            records = value if isinstance(value, list) else None
    except (ValueError, RecursionError):
        return None
    if not records or len(records) < 5 or not all(isinstance(item, dict) for item in records[:50]):
        return None
    headers: list[str] = []
    for item in records[:200]:
        for key in item:
            if isinstance(key, str) and key not in headers and len(headers) < 500:
                headers.append(key)
    shared = sum(sum(key in item for key in headers) for item in records[:50]) / (len(headers) * min(50, len(records)) or 1)
    if shared < 0.5:
        return None

    def rows():
        for number, item in enumerate(records, 1):
            yield number, [item.get(key) if not isinstance(item.get(key), (dict, list)) else None for key in headers]

    return Content(member, "JSON records", text, False, len(records), headers, tables=[Table("", headers, rows(), len(records))])


PG_DATA_FILE = re.compile(r"(?:^|/)(?:base/\d+|global)/\d+(?:_vm|_fsm|\.\d+)?$")
DATABASE_BINARY = {".mdb", ".accdb", ".mdf", ".ldf", ".ndf", ".bak", ".ibd", ".frm", ".myd", ".myi", ".wt", ".rdb",
                   ".dump", ".backup"}
PRINTABLE = re.compile(rb"[\x20-\x7e\t]{4,}")
UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def database_strings(member: str, data: bytes, limits: Limits) -> Content:
    pieces = [match.group().decode("ascii", "replace") for match in PRINTABLE.finditer(data[:limits.file_bytes])]
    pieces += [match.group().decode("utf-16-le", "replace") for match in UTF16.finditer(data[:limits.file_bytes])]
    text = "\n".join(pieces)[:limits.file_bytes]
    return Content(member, "Database strings", text,
                   reason="Approximate: readable strings scanned without restoring the database")


class LibArchive:
    """Read 7z/RAR streams through libarchive without extracting to a filesystem."""

    def __init__(self, data: bytes):
        self.lib = ctypes.CDLL("libarchive.so.13")
        signatures = {
            "archive_read_new": (ctypes.c_void_p, []),
            "archive_read_support_filter_all": (ctypes.c_int, [ctypes.c_void_p]),
            "archive_read_support_format_all": (ctypes.c_int, [ctypes.c_void_p]),
            "archive_read_open_memory": (ctypes.c_int, [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]),
            "archive_read_next_header": (ctypes.c_int, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]),
            "archive_entry_pathname": (ctypes.c_char_p, [ctypes.c_void_p]),
            "archive_entry_filetype": (ctypes.c_uint, [ctypes.c_void_p]),
            "archive_entry_size": (ctypes.c_longlong, [ctypes.c_void_p]),
            "archive_entry_hardlink": (ctypes.c_char_p, [ctypes.c_void_p]),
            "archive_entry_is_encrypted": (ctypes.c_int, [ctypes.c_void_p]),
            "archive_read_data": (ctypes.c_ssize_t, [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]),
            "archive_read_free": (ctypes.c_int, [ctypes.c_void_p]),
            "archive_error_string": (ctypes.c_char_p, [ctypes.c_void_p]),
        }
        for name, (result, arguments) in signatures.items():
            function = getattr(self.lib, name)
            function.restype = result
            function.argtypes = arguments
        self.data = data
        self.handle = self.lib.archive_read_new()
        try:
            self.lib.archive_read_support_filter_all(self.handle)
            self.lib.archive_read_support_format_all(self.handle)
            if self.lib.archive_read_open_memory(self.handle, data, len(data)) != 0:
                self.fail()
        except BaseException:
            self.close()
            raise

    def fail(self):
        error = (self.lib.archive_error_string(self.handle) or b"").lower()
        raise Bounded("encrypted, not inspected" if b"encrypt" in error or b"password" in error
                      else "Archive reader failed or format is unsupported")

    def entries(self):
        entry = ctypes.c_void_p()
        while True:
            status = self.lib.archive_read_next_header(self.handle, ctypes.byref(entry))
            if status == 1:
                return
            if status < -20 or not entry.value:
                self.fail()
            path = (self.lib.archive_entry_pathname(entry) or b"").decode("utf-8", "surrogateescape")
            yield (path, self.lib.archive_entry_filetype(entry), self.lib.archive_entry_size(entry),
                   bool(self.lib.archive_entry_hardlink(entry)), self.lib.archive_entry_is_encrypted(entry) == 1)

    def read(self, size: int) -> bytes:
        buffer = ctypes.create_string_buffer(size)
        received = self.lib.archive_read_data(self.handle, buffer, size)
        if received < 0:
            self.fail()
        return buffer.raw[:received]

    def close(self):
        self.lib.archive_read_free(self.handle)


def excel_dates(styles, workbook):
    from openpyxl.styles.numbers import BUILTIN_FORMATS, is_date_format
    from openpyxl.utils.datetime import MAC_EPOCH, WINDOWS_EPOCH

    formats = {int(n.get("numFmtId")): n.get("formatCode", "") for n in styles.findall("{*}numFmts/{*}numFmt")}
    dates = set()
    for index, xf in enumerate(styles.findall("{*}cellXfs/{*}xf")):
        number = int(xf.get("numFmtId", "0"))
        if is_date_format(formats.get(number, BUILTIN_FORMATS.get(number, ""))):
            dates.add(str(index))
    properties = workbook.find("{*}workbookPr")
    mac = properties is not None and properties.get("date1904") in {"1", "true"}
    return dates, MAC_EPOCH if mac else WINDOWS_EPOCH


def worksheet(data: bytes, member: str, shared: list[str], dates=(), epoch=None) -> Content:
    from openpyxl.utils.datetime import from_excel

    birth_columns = set()
    root = ElementTree.fromstring(data)
    rows = root.findall(".//{*}sheetData/{*}row")
    headers: list[str] = []
    lines = []
    table_rows = []
    for row_index, row in enumerate(rows):
        values: dict[int, str] = {}
        for index, cell in enumerate(row.findall("{*}c")):
            reference = re.match(r"^([A-Z]{1,3})", cell.get("r", ""))
            column = index
            if reference:
                column = 0
                for letter in reference[1]:
                    column = column * 26 + ord(letter) - 64
                column -= 1
            if column >= 16384:
                raise Bounded("Spreadsheet column limit reached")
            cell_type = cell.get("t")
            value = cell.findtext("{*}v") or ""
            if cell_type == "s":
                index = int(value)
                if index < 0 or index >= len(shared):
                    raise Bounded("Spreadsheet shared string is unavailable")
                value = shared[index]
            elif cell_type == "inlineStr":
                value = "".join(tag.text or "" for tag in cell.findall(".//{*}t"))
            elif column in birth_columns and value:
                if cell_type == "d":
                    value = value.split("T", 1)[0]
                elif cell_type in (None, "n") and cell.get("s") in dates:
                    try:
                        value = from_excel(float(value), epoch).date().isoformat()
                    except (ValueError, OverflowError, AttributeError):
                        pass
            values[column] = value
        if row_index == 0 and values:
            headers = [values.get(index, "") for index in range(max(values) + 1)]
            birth_columns = {i for i, h in enumerate(headers) if column_type(h) == "date-of-birth"}
        elif values:
            table_rows.append((row_index + 1, [values.get(index, "") for index in range(max(values) + 1)]))
        lines.append(" | ".join(value for _, value in sorted(values.items())))
    records = max(0, len(rows) - bool(headers))
    return Content(member, "Spreadsheet", "\n".join(lines), False, records, headers,
                   tables=[Table("", headers, iter(table_rows), records)])


def archive_parts(data: bytes, suffix: str, member: str, budget: Budget, depth: int, office: bool):
    if depth >= budget.limits.archive_depth:
        raise Bounded("Archive nesting limit reached")
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            seen = set()
            spreadsheet = suffix in {".xlsx", ".xlsm"}
            shared_strings = []
            dates, epoch = set(), None
            metadata = {}
            if spreadsheet and {"xl/styles.xml", "xl/workbook.xml"} <= set(archive.namelist()):
                for key in ("xl/styles.xml", "xl/workbook.xml"):
                    info = archive.getinfo(key)
                    if (info.flag_bits & 1 or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG)
                            or info.file_size > max(info.compress_size, 1) * budget.limits.archive_ratio):
                        break
                    with archive.open(info) as stream:
                        metadata[info] = budget.read(stream, info.file_size)
                if len(metadata) == 2:
                    try:
                        dates, epoch = excel_dates(
                            ElementTree.fromstring(metadata[archive.getinfo("xl/styles.xml")]),
                            ElementTree.fromstring(metadata[archive.getinfo("xl/workbook.xml")]))
                    except (ValueError, TypeError, ElementTree.ParseError):
                        yield Content(member, "Spreadsheet", reason="Date styles unavailable")

            if spreadsheet and "xl/sharedStrings.xml" in archive.namelist():
                info = archive.getinfo("xl/sharedStrings.xml")
                if info.flag_bits & 1:
                    raise Bounded("encrypted, not inspected")
                budget.entry()
                if info.file_size > max(info.compress_size, 1) * budget.limits.archive_ratio:
                    raise Bounded("Spreadsheet shared strings exceed the compression ratio limit")
                with archive.open(info) as stream:
                    dictionary = ElementTree.fromstring(budget.read(stream, info.file_size))
                shared_strings = ["".join(node.text or "" for node in item.findall(".//{*}t"))
                                  for item in dictionary.findall("{*}si")]
                yield Content(f"{member + ' / ' if member else ''}xl/sharedStrings.xml", "Spreadsheet",
                              "\n".join(shared_strings))
                seen.add("xl/sharedStrings.xml")
            for info in archive.infolist():
                if spreadsheet and info.filename == "xl/sharedStrings.xml" and info is archive.getinfo(info.filename):
                    continue
                budget.entry()
                name = ""
                try:
                    name = member_name(info.filename)
                    location = f"{member + ' / ' if member else ''}{name}"
                    if name in seen:
                        raise Bounded("Duplicate archive member name")
                    seen.add(name)
                    mode = stat.S_IFMT(info.external_attr >> 16)
                    if mode not in (0, stat.S_IFREG, stat.S_IFDIR):
                        raise Bounded("Archive link or special entry skipped")
                    if info.is_dir():
                        continue
                    if info.flag_bits & 1:
                        raise Bounded("encrypted, not inspected")
                    media = office and name.startswith(("word/media/", "xl/media/", "ppt/media/")) and (
                        PurePosixPath(name.lower()).suffix in IMAGES)
                    if office and not media and not name.endswith((".xml", ".rels")):
                        yield Content(location, "Office", reason="Office binary, image or embedded attachment not inspected",
                                      skipped=True)
                        continue
                    if info.file_size > max(info.compress_size, 1) * budget.limits.archive_ratio:
                        raise Bounded("Archive compression ratio limit reached")
                    if info in metadata:
                        body = metadata.pop(info)
                    else:
                        with archive.open(info) as stream:
                            body = budget.read(stream, info.file_size)
                except (Bounded, RuntimeError, NotImplementedError, zipfile.BadZipFile) as error:
                    reason = str(error) if isinstance(error, Bounded) else "ZIP member could not be read"
                    yield Content(f"{member} / Entry {budget.entries}".strip(" /"), "Archive", reason=reason, skipped=True)
                    continue
                if media:
                    yield from image_parts(location, body, budget.limits)
                elif spreadsheet and re.fullmatch(r"xl/worksheets/sheet[0-9]+\.xml", name):
                    try:
                        yield worksheet(body, location, shared_strings, dates, epoch)
                    except (Bounded, ValueError, ElementTree.ParseError):
                        yield Content(location, "Spreadsheet", reason="Worksheet rejected or shared strings unavailable", skipped=True)
                else:
                    yield from parse(body, name, location, budget, depth + 1, office_xml=office)
        return
    if suffix == ".gz" and not data[:2] == b"\x1f\x8b":
        raise Bounded("Invalid gzip content")
    archive = LibArchive(data)
    try:
        # Libarchive treats a plain gzip stream as raw data only when explicitly enabled.
        for raw_name, kind, size, hardlink, encrypted in archive.entries():
            budget.entry()
            try:
                name = member_name(raw_name)
                if kind == stat.S_IFDIR:
                    continue
                if kind != stat.S_IFREG or hardlink:
                    raise Bounded("Archive link or special entry skipped")
                if encrypted:
                    raise Bounded("encrypted, not inspected")
                body = budget.read(archive, size if size >= 0 else None)
            except Bounded as error:
                yield Content(f"{member} / Entry {budget.entries}".strip(" /"), "Archive", reason=str(error), skipped=True)
                continue
            location = f"{member + ' / ' if member else ''}{name}"
            yield from parse(body, name, location, budget, depth + 1)
    finally:
        archive.close()


def dat_delimiter(text: str) -> str | None:
    """Keep prose rules active unless a recognized header and matching data row indicate a table."""
    sample = text[:65536]
    for delimiter in ("|", "\t", ";", ","):
        reader = csv.reader(io.StringIO(sample), delimiter=delimiter, strict=True)
        try:
            header = next(reader, [])
            if len(header) > 1 and len(next(reader, [])) == len(header) and any(
                    column_type(field) or SENSITIVE_HEADER.fullmatch(field.strip()) for field in header):
                return delimiter
        except csv.Error:
            continue
    return None


def tabular(member: str, text: str, delimiter: str) -> Content:
    csv.field_size_limit(16 * 1024**2)
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    headers = next(reader, [])
    records = max(0, text.count("\n") + int(bool(text) and not text.endswith("\n")) - bool(headers))

    def rows():
        source = csv.reader(io.StringIO(text), delimiter=delimiter)
        next(source, None)
        for row in source:
            yield source.line_num, row

    return Content(member, "TSV" if delimiter == "\t" else "CSV", text, False, records, headers,
                   tables=[Table("", headers, rows(), records)])


def word_tables(document, member):
    for number, table in enumerate(document.iterfind(".//{*}tbl"), 1):
        rows = [["".join(t.text or "" for t in cell.iterfind(".//{*}t"))
                 for cell in row.findall("{*}tc")] for row in table.findall("{*}tr")]
        if len(rows) > 1:
            # Keep the document's prose checks separate from the structured table scan.
            yield Content(f"{member} / Table {number}", "Office XML", records=len(rows) - 1,
                          tables=[Table("", rows[0], enumerate(rows[1:], 2), len(rows) - 1)])


def xml_text(document) -> str:
    lines = ["".join(node.text or "" for node in paragraph.findall(".//{*}t"))
             for paragraph in document.findall(".//{*}p")]
    for node in document.iter():
        tag = node.tag.rsplit("}", 1)[-1]
        if tag in {"t", "v", "f"} and node.text:
            lines.append(node.text)
            continue
        if node.text and node.text.strip():
            lines.append(f"{tag}: {node.text.strip()}")
        for name, value in node.attrib.items():
            lines.append(f"{tag} {name}: {value}")
    return "\n".join(lines)


def legacy_word(member: str, stream: bytes) -> Content:
    """Recover text runs from unencrypted Word 97+ streams, without interpreting macros."""
    if len(stream) < 32 or stream[:2] != b"\xec\xa5":
        return Content(member, "Legacy Office", reason="Unknown Word stream", skipped=True)
    flags = int.from_bytes(stream[10:12], "little")
    if flags & 0x8100:
        return Content(member, "Legacy Office", reason="encrypted, not inspected", skipped=True)
    start = int.from_bytes(stream[24:28], "little")
    end = int.from_bytes(stream[28:32], "little")
    if not 32 <= start < end <= len(stream):
        return Content(member, "Legacy Office", reason="Invalid Word text range", skipped=True)
    body = stream[start:end]
    runs = re.finditer(rb"(?:[ -~\t\r\n]\x00){4,}|[ -~\t\r\n]{4,}", body)
    text = "\n".join(m[0].decode("utf-16-le" if m[0][1] == 0 else "ascii") for m in runs)
    return Content(member, "Legacy Office", text, skipped=not text,
                   reason="Partial Word text recovery. Formatting, revisions and embedded objects are unverified")


def parse(data: bytes, name: str, member: str, budget: Budget, depth: int = 0, *, office_xml: bool = False,
          companions: dict | None = None):
    suffix = PurePosixPath(name.lower()).suffix
    utf16 = data.startswith((b"\xff\xfe", b"\xfe\xff"))
    limits = budget.limits
    try:
        if office_xml:
            document = ElementTree.fromstring(data)
            yield Content(member, "Office XML", xml_text(document))
            if name.startswith("word/"):
                yield from word_tables(document, member)
        elif data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            import olefile

            with olefile.OleFileIO(data) as ole:
                encrypted = ole.exists("EncryptedPackage") or ole.exists("EncryptionInfo")
                if not encrypted and ole.exists("WordDocument"):
                    with ole.openstream("WordDocument") as stream:
                        yield legacy_word(member, stream.read(limits.file_bytes))
                    return
            yield Content(member, "Legacy Office", reason="encrypted, not inspected" if encrypted else
                          "Legacy Office content has no approved extractor", skipped=True)
        elif data.startswith((b"%PDF-",)) or suffix == ".pdf":
            yield from pdf_parts(member, data, limits)
        elif data.startswith(b"SQLite format 3\0"):
            yield from sqlite_parts(member, data, limits)
        elif data[8:12] == b"DUCK" or suffix == ".duckdb":
            yield from duckdb_parts(member, data, limits, (companions or {}).get(".wal"))
        elif suffix in {".pkl", ".pickle", ".joblib"} or (data[:1] == b"\x80" and data[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05")):
            text, reason = pickle_strings(data, budget)
            yield Content(member, "Pickle strings", text, reason=reason, skipped=not text)
        elif suffix in DATABASE_BINARY:
            yield database_strings(member, data, limits)
        elif suffix in IMAGES or data.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF89a")):
            yield from image_parts(member, data, limits)
        elif (suffix in {".dcm", ".dicom"} or data[128:132] == b"DICM"):
            import pydicom

            dataset = pydicom.dcmread(io.BytesIO(data), stop_before_pixels=True, force=True)
            if not len(dataset):
                raise Bounded("No readable DICOM header")
            text = "\n".join(f"{item.keyword}: {item.value}" for item in dataset.iterall() if item.VR not in {"OB", "OW", "UN", "SQ"})
            yield Content(member, "DICOM", text, health=True,
                          reason="DICOM pixel data and burned-in annotations were not inspected")
        elif data.startswith(b"\x1f\x8b") and suffix == ".gz" and not name.lower().endswith(".tar.gz"):
            try:
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                    body = budget.read(stream)
                if depth >= limits.archive_depth:
                    raise Bounded("Archive nesting limit reached")
                child = PurePosixPath(name).name[:-3] or "gzip-data"
                yield from parse(body, child, f"{member + ' / ' if member else ''}{child}", budget, depth + 1)
            except OSError:
                raise Bounded("Invalid gzip content") from None
        elif (suffix in ARCHIVE | OFFICE or data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"7z\xbc\xaf\x27\x1c", b"Rar!"))
              or data[257:262] == b"ustar"):
            yield from archive_parts(data, suffix, member, budget, depth, suffix in OFFICE)
        elif suffix in {".doc", ".xls", ".ppt"}:
            yield Content(member, "Legacy Office", reason="Legacy Office content has no approved extractor", skipped=True)
        elif PG_DATA_FILE.search(name.replace("\\", "/")) or PurePosixPath(name).name.lower() in {"ibdata1", "dump.rdb", "mysql.ibd"}:
            yield database_strings(member, data, limits)
        elif not utf16 and (b"\0" in data or sum(
                byte < 32 and byte not in (9, 10, 12, 13, 27, 28, 29, 30, 31)
                for byte in data[:4096]) > min(4096, len(data)) // 15):
            yield Content(member, "Binary", reason="Unsupported binary format", skipped=True)
        else:
            try:
                text = data.decode("utf-16" if utf16 else "utf-8-sig")
            except UnicodeDecodeError:
                from charset_normalizer import from_bytes

                match = from_bytes(data[:65536]).best()
                if match is None:
                    raise Bounded("Unknown text encoding") from None
                text = data.decode(match.encoding)
            health = (suffix in HEALTH_EXT or text.lstrip().startswith(("MSH|", "ISA*", "ST*837", "ST*835"))
                      or ('"resourceType"' in text and any(f'"{kind}"' in text for kind in ("Patient", "Bundle", "Encounter", "Observation")))
                      or "urn:hl7-org" in text or "<ClinicalDocument" in text
                      or "http://hl7.org/fhir" in text)
            if suffix in {".csv", ".tsv"}:
                yield tabular(member, text, "," if suffix == ".csv" else "\t")
            elif suffix == ".dat" and not health and (delimiter := dat_delimiter(text)):
                yield tabular(member, text, delimiter)
            elif suffix == ".ipynb":
                yield from notebook_parts(member, text)
            elif suffix in {".json", ".jsonl", ".ndjson"} and not health and (
                    records := json_records(member, text, "jsonl" if suffix != ".json" else "json")) is not None:
                yield records
            elif suffix == ".sql":
                records = max(text.upper().count("INSERT INTO"), sum(line.startswith("(") for line in text.splitlines()))
                yield Content(member, "SQL dump", text, records=records,
                              reason="SQL row inspection covers literal INSERT, REPLACE and default text COPY rows")
            elif suffix in {".eml", ".mbox"}:
                yield from email_parts(member, text, budget, depth)
            else:
                yield Content(member, "Healthcare record" if health else "Text", text, health)
    except Bounded as error:
        yield Content(member, "Input", reason=str(error), skipped=True)
    except (OSError, ValueError, RuntimeError, OverflowError, csv.Error, sqlite3.Error, zipfile.BadZipFile,
            tarfile.TarError, ElementTree.ParseError, subprocess.TimeoutExpired, ImportError):
        yield Content(member, "Input", reason="Parser rejected the input or exceeded its time limit", skipped=True)


def email_parts(member: str, text: str, budget: Budget, depth: int):
    from email import policy
    from email.parser import Parser

    yield Content(member, "Email", text)
    if depth >= budget.limits.archive_depth:
        raise Bounded("Email attachment nesting limit reached")
    if text.startswith("From "):
        messages = []
        current = []
        for line in text.splitlines(keepends=True):
            if line.startswith("From ") and current:
                messages.append("".join(current))
                current = []
            current.append(line)
        if current:
            messages.append("".join(current))
    else:
        messages = [text]
    for source in messages:
        message = Parser(policy=policy.default).parsestr(source)
        for part in message.walk():
            if part.is_multipart():
                continue
            budget.entry()
            payload = part.get_payload(decode=True)
            if payload:
                name = part.get_filename() or f"body-{budget.entries}.txt"
                location = f"{member + ' / ' if member else ''}MIME part {budget.entries}"
                body = budget.read(io.BytesIO(payload), len(payload))
                yield from parse(body, name, location, budget, depth + 1)
