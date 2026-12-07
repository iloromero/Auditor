"""Reference refreshes from fixed official URLs and offline advisory lookup."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from packaging.version import InvalidVersion, Version

from .config import Paths, read_json, write_json

ECOSYSTEMS = ("PyPI", "npm", "Maven", "Go", "Packagist", "RubyGems", "NuGet", "crates.io", "Debian", "Ubuntu")
DISTRIBUTIONS = {"Debian", "Ubuntu"}
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"
ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{2,100}\Z")
TABLE = """CREATE TABLE affected (
    name TEXT NOT NULL, advisory TEXT NOT NULL, versions TEXT NOT NULL, ranges TEXT NOT NULL
)"""


class ReferenceError(Exception):
    pass


def fetch(url: str, path: Path, maximum: int) -> str:
    import httpx

    sha256 = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    size = 0
    try:
        with httpx.Client(trust_env=False, follow_redirects=False, timeout=httpx.Timeout(60, connect=10)) as client:
            with client.stream("GET", url, headers={"Accept-Encoding": "identity"}) as response:
                response.raise_for_status()
                length = response.headers.get("Content-Length")
                if length and not 0 < int(length) <= maximum:
                    raise ReferenceError("Download size is outside the permitted range")
                with path.open("wb") as stream:
                    for chunk in response.iter_raw():
                        size += len(chunk)
                        if size > maximum:
                            raise ReferenceError("Download exceeded the permitted size")
                        sha256.update(chunk)
                        md5.update(chunk)
                        stream.write(chunk)
                    stream.flush()
                    os.fsync(stream.fileno())
                checksum = re.search(r"(?:^|,\s*)md5=([^,\s]+)", response.headers.get("x-goog-hash", ""))
                if checksum and not md5.digest() == base64.b64decode(checksum[1], validate=True):
                    raise ReferenceError("Publisher checksum did not match")
                if size == 0 or (length and size != int(length)):
                    raise ReferenceError("Download was incomplete")
    except (httpx.HTTPError, ValueError, OSError):
        raise ReferenceError("Official reference download failed") from None
    return sha256.hexdigest()


def release_key(ecosystem_field: str, ecosystem: str) -> str | None:
    """Debian:12 -> "12"; Ubuntu:22.04:LTS -> "22.04"; None when the record does not belong to the ecosystem."""
    if ecosystem_field == ecosystem:
        return ""
    if not ecosystem_field.startswith(ecosystem + ":"):
        return None
    parts = ecosystem_field.split(":")
    return parts[1] if len(parts) > 1 else ""


def canonical(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if ecosystem in {"npm", "Packagist", "NuGet"} else name


def index_osv(archive_path: Path, database_path: Path, ecosystem: str) -> int:
    count = 0
    expanded = 0
    with zipfile.ZipFile(archive_path) as archive, sqlite3.connect(database_path) as database:
        database.execute(TABLE)
        members = archive.infolist()
        if len(members) > 500_000:
            raise ReferenceError("Advisory archive entry limit exceeded")
        for member in members:
            if not member.filename.endswith(".json") or member.flag_bits & 1 or member.file_size > 8 * 1024**2:
                raise ReferenceError("Unsupported member in advisory archive")
            expanded += member.file_size
            if expanded > 3 * 1024**3:
                raise ReferenceError("Advisory archive expansion limit exceeded")
            record = json.loads(archive.read(member))
            if not isinstance(record, dict) or not ADVISORY_ID.fullmatch(record.get("id", "")):
                raise ReferenceError("Invalid OSV advisory record")
            if record.get("withdrawn"):
                continue
            for affected in record.get("affected", []):
                package = affected.get("package") or {}
                release = release_key(str(package.get("ecosystem", "")), ecosystem)
                if release is None or not isinstance(package.get("name"), str):
                    continue
                if ecosystem in DISTRIBUTIONS and not release:
                    continue
                key = canonical(ecosystem, package["name"])
                if ecosystem in DISTRIBUTIONS:
                    key = f"{release}|{key}"
                database.execute("INSERT INTO affected VALUES (?, ?, ?, ?)", (
                    key, record["id"],
                    json.dumps(affected.get("versions", [])), json.dumps(affected.get("ranges", [])),
                ))
                count += 1
        if not count:
            raise ReferenceError("The OSV archive contained no indexable advisory records")
        database.execute("CREATE INDEX affected_name ON affected(name)")
    return count


def refresh(paths: Paths, ecosystems: list[str]) -> list[dict]:
    from .jobs import locked, timestamp

    if any(ecosystem not in ECOSYSTEMS for ecosystem in ecosystems):
        raise ReferenceError("Unsupported OSV ecosystem")
    paths.prepare()
    results = []
    with locked(paths):
        paths.reference.mkdir(mode=0o700, parents=True, exist_ok=True)
        for dataset in ("PSL", *dict.fromkeys(ecosystems)):
            info_path = paths.reference / f"{dataset}.json"
            with tempfile.TemporaryDirectory(dir=paths.reference, prefix=".refresh-") as scratch:
                temporary = Path(scratch)
                source = PSL_URL if dataset == "PSL" else OSV_URL.format(ecosystem=quote(dataset, safe=""))
                record = {"dataset": dataset, "source": source, "installed": timestamp()}
                try:
                    download = temporary / "download"
                    record["sha256"] = fetch(source, download, 2 * 1024**2 if dataset == "PSL" else 384 * 1024**2)
                    if dataset == "PSL":
                        text = download.read_text(encoding="utf-8")
                        if "// ===BEGIN ICANN DOMAINS===" not in text or "// ===END ICANN DOMAINS===" not in text:
                            raise ReferenceError("Public Suffix List format check failed")
                        artifact = download
                        name = f"public-suffix-{record['sha256'][:16]}.dat"
                    else:
                        artifact = temporary / "index.sqlite"
                        record["records"] = index_osv(download, artifact, dataset)
                        name = f"osv-{dataset}-{record['sha256'][:16]}.sqlite"
                    artifact.chmod(0o600)
                    os.replace(artifact, paths.reference / name)
                    record["artifact"] = name
                    write_json(info_path, record)
                    results.append({"dataset": dataset, "status": "installed", "sha256": record["sha256"],
                                    "records": record.get("records")})
                except (ReferenceError, ValueError, KeyError, TypeError, zipfile.BadZipFile, sqlite3.Error, OSError) as error:
                    status = str(error) if isinstance(error, ReferenceError) else "Reference validation or indexing failed"
                    results.append({"dataset": dataset, "status": status})
    return results


def describe(paths: Paths, max_age: int) -> list[dict]:
    output = []
    for name in ("PSL", *ECOSYSTEMS):
        metadata = read_json(paths.reference / f"{name}.json")
        if not metadata:
            state = "Bundled fallback; refresh date unavailable" if name == "PSL" else "Offline snapshot missing"
        else:
            age = max(0, (datetime.now(timezone.utc) - datetime.fromisoformat(metadata["installed"])).days)
            state = f"{age} days old · SHA-256 {metadata['sha256']}"
            if age > max_age:
                state += f" · stale (limit {max_age} days)"
        output.append({"name": name, "status": state})
    return output


def artifact(reference: Path, dataset: str) -> Path | None:
    metadata = read_json(reference / f"{dataset}.json")
    if not metadata:
        return None
    filename = metadata.get("artifact", "")
    if filename == Path(filename).name and filename:
        target = reference / filename
        if target.is_file() and not target.is_symlink():
            return target
    return None


def dpkg_order(character: str) -> int:
    if character == "~":
        return -1
    if character.isdigit():
        return 0
    if character.isalpha():
        return ord(character)
    return ord(character) + 256


def dpkg_part(left: str, right: str) -> int:
    while left or right:
        a = re.match(r"[^0-9]*", left)[0]
        b = re.match(r"[^0-9]*", right)[0]
        for index in range(max(len(a), len(b))):
            x = dpkg_order(a[index]) if index < len(a) else 0
            y = dpkg_order(b[index]) if index < len(b) else 0
            if x != y:
                return -1 if x < y else 1
        left, right = left[len(a):], right[len(b):]
        c = re.match(r"[0-9]*", left)[0]
        d = re.match(r"[0-9]*", right)[0]
        if int(c or 0) != int(d or 0):
            return -1 if int(c or 0) < int(d or 0) else 1
        left, right = left[len(c):], right[len(d):]
    return 0


def dpkg_compare(left: str, right: str) -> int:
    """Debian version comparison: epoch, upstream version, then Debian revision."""
    def split(value):
        epoch, _, rest = value.rpartition(":") if ":" in value else ("0", "", value)
        upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "0")
        return int(epoch or 0), upstream, revision

    a, b = split(left.strip()), split(right.strip())
    if a[0] != b[0]:
        return -1 if a[0] < b[0] else 1
    return dpkg_part(a[1], b[1]) or dpkg_part(a[2], b[2])


class DpkgVersion:
    def __init__(self, value: str):
        if not re.fullmatch(r"(?:\d+:)?[0-9][A-Za-z0-9.+~:-]*", value.strip()):
            raise InvalidVersion(value)
        self.value = value.strip()

    def __lt__(self, other):
        return dpkg_compare(self.value, other.value) < 0

    def __le__(self, other):
        return dpkg_compare(self.value, other.value) <= 0

    def __ge__(self, other):
        return dpkg_compare(self.value, other.value) >= 0


def version(value: str, ecosystem: str):
    if ecosystem in DISTRIBUTIONS:
        return DpkgVersion(value)
    text = value.lstrip("vV")
    if ecosystem in {"Maven", "Go", "npm", "crates.io", "RubyGems", "NuGet", "Packagist"}:
        parts = re.fullmatch(r"(\d+(?:\.\d+){0,3})(?:[-.]?(alpha|beta|rc|preview|pre)[. -]?(\d*))?", text, re.I)
        if not parts:
            raise InvalidVersion(value)
        text = parts[1] + ((parts[2] or "") + (parts[3] or "") if parts[2] else "")
    return Version(text)


def in_range(candidate: str, ranges: list, ecosystem: str, *, fixes_only: bool = False) -> bool:
    try:
        installed = version(candidate, ecosystem)
    except InvalidVersion:
        return False
    for release_range in ranges:
        if release_range.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        active = False
        for event in release_range.get("events", []):
            try:
                if "introduced" in event:
                    active = event["introduced"] == "0" or installed >= version(event["introduced"], ecosystem)
                elif "fixed" in event or "limit" in event:
                    if active and (not fixes_only or "fixed" in event) and installed < version(event.get("fixed", event.get("limit")), ecosystem):
                        return True
                    active = False
                elif "last_affected" in event:
                    if not fixes_only and active and installed <= version(event["last_affected"], ecosystem):
                        return True
                    active = False
            except InvalidVersion:
                active = False
                break
        if active and not fixes_only:
            return True
    return False


def advisories(reference: Path, ecosystem: str, dependencies: list[tuple[str, str]], *, fixes_only: bool = False) -> dict | None:
    release = ""
    if ":" in ecosystem:
        ecosystem, release = ecosystem.split(":", 1)
    path = artifact(reference, ecosystem)
    if path is None:
        return None
    matches = {}
    with sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True) as database:
        for name, installed in dependencies:
            key = canonical(ecosystem, name)
            if ecosystem in DISTRIBUTIONS:
                key = f"{release}|{key}"
            hits = [advisory for advisory, listed, ranges in database.execute(
                "SELECT advisory, versions, ranges FROM affected WHERE name = ?", (key,),
            ) if (not fixes_only and installed in json.loads(listed))
                or in_range(installed, json.loads(ranges), ecosystem, fixes_only=fixes_only)]
            if hits:
                matches[(name, installed)] = sorted(set(hits))
    return matches


def os_release(text: str) -> str | None:
    """Return Debian:<major> or Ubuntu:<version> from an os-release or debian_version file."""
    values = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', text, re.M))
    identity = values.get("ID", "").lower()
    if identity == "debian" and values.get("VERSION_ID"):
        return "Debian:" + values["VERSION_ID"].split(".")[0]
    if identity == "ubuntu" and values.get("VERSION_ID"):
        return "Ubuntu:" + values["VERSION_ID"]
    match = re.fullmatch(r"\s*(\d+)(?:\.\d+)*\s*", text)
    if match:
        return "Debian:" + match[1]
    return None


def dpkg_status(content: str) -> list[tuple[str, str]]:
    """Installed source packages and versions from a dpkg status database (OSV keys Debian data by source package)."""
    installed = []
    for stanza in content.split("\n\n"):
        fields = dict(re.findall(r"^([A-Za-z-]+):\s*(.*)$", stanza, re.M))
        if "install ok installed" not in fields.get("Status", "") or not fields.get("Version"):
            continue
        source = fields.get("Source", fields.get("Package", "")).strip()
        version_value = fields["Version"].strip()
        match = re.fullmatch(r"(\S+)\s+\(([^)]+)\)", source)
        if match:
            source, version_value = match[1], match[2]
        if source:
            installed.append((source, version_value))
    return sorted(set(installed))


def dependencies(name: str, content: str) -> tuple[str, list[tuple[str, str]], bool] | None:
    pinned = []
    incomplete = False
    if re.fullmatch(r"requirements(?:[-_.][\w.-]+)?\.(?:txt|lock)", name, flags=re.I) or name == "requirements.lock":
        for line in content.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9.\-+!]+)(?:\s|$)", line)
            if match:
                pinned.append((match[1], match[2]))
            else:
                incomplete = True
        return "PyPI", pinned, incomplete
    if name == "go.mod":
        for line in content.splitlines():
            match = re.match(r"^\s*(?:require\s+)?([A-Za-z0-9./_~-]+)\s+(v[0-9][A-Za-z0-9.+-]+)", line)
            if match:
                pinned.append((match[1], match[2]))
        return "Go", pinned, "replace " in content or "exclude " in content
    if name == "Cargo.lock":
        import tomllib

        data = tomllib.loads(content)
        return "crates.io", [(item["name"], item["version"]) for item in data.get("package", [])
                            if "name" in item and "version" in item], False
    if name == "package-lock.json":
        data = json.loads(content)
        for path, item in data.get("packages", {}).items():
            version = item.get("version")
            if path and version and not item.get("link"):
                pinned.append((item.get("name") or path.split("node_modules/")[-1], version))
        if not pinned:
            for package, item in data.get("dependencies", {}).items():
                if item.get("version"):
                    pinned.append((package, item["version"]))
            incomplete = bool(pinned)
        return "npm", pinned, incomplete
    if name == "composer.lock":
        data = json.loads(content)
        return "Packagist", [(item["name"], item["version"]) for item in
                            [*data.get("packages", []), *data.get("packages-dev", [])]], False
    if name == "Gemfile.lock":
        for line in content.splitlines():
            match = re.match(r"^ {4}([A-Za-z0-9_.-]+) \(([A-Za-z0-9.+-]+)\)$", line)
            if match:
                pinned.append((match[1], match[2]))
        return "RubyGems", pinned, not bool(pinned)
    if name == "packages.lock.json":
        data = json.loads(content)
        for framework in data.get("dependencies", {}).values():
            pinned.extend((package, item["resolved"]) for package, item in framework.items() if item.get("resolved"))
        return "NuGet", pinned, not bool(pinned)
    if name == "pom.xml":
        from defusedxml import ElementTree

        root = ElementTree.fromstring(content)
        for dependency in root.findall("./{*}dependencies/{*}dependency"):
            group = dependency.findtext("{*}groupId")
            package = dependency.findtext("{*}artifactId")
            installed = dependency.findtext("{*}version")
            if group and package and installed and "$" not in installed:
                pinned.append((group + ":" + package, installed))
            else:
                incomplete = True
        return "Maven", pinned, incomplete
    if name in {"package.json", "pyproject.toml", "poetry.lock", "yarn.lock", "pnpm-lock.yaml", "Cargo.toml"}:
        return "", [], True
    return None
