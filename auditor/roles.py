"""File roles (v2 section 3). The role decides which rules run on an input."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

GENERATED, SOURCE, CONFIG, NOTEBOOK_CODE, NOTEBOOK_OUTPUT, DATA, DOCUMENT, PROSE, LOG = (
    "generated", "source", "config", "notebook-code", "notebook-output", "data", "document", "prose", "log")
ROLES = (GENERATED, SOURCE, CONFIG, NOTEBOOK_CODE, NOTEBOOK_OUTPUT, DATA, DOCUMENT, PROSE, LOG)
ROLE_LABELS = {
    GENERATED: "Generated or third-party", SOURCE: "Source code", CONFIG: "Configuration",
    NOTEBOOK_CODE: "Notebook code", NOTEBOOK_OUTPUT: "Notebook output", DATA: "Data", DOCUMENT: "Document",
    PROSE: "Documentation", LOG: "Log or tool output",
}

GENERATED_DIRS = {"node_modules", "vendor", "vendors", "dist", "build", "_build", "site-packages", "bower_components",
                  ".next", ".nuxt", "__pycache__", ".venv", "venv", ".tox", "htmlcov", ".cache", ".mypy_cache",
                  ".pytest_cache", ".ruff_cache", ".gradle", ".parcel-cache", ".svelte-kit", "jspm_packages",
                  "_static", ".docusaurus", "coverage", ".turbo", ".yarn", "wheelhouse", "egg-info", ".eggs"}
LOCK_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "bun.lock", "bun.lockb", "poetry.lock",
              "pipfile.lock", "cargo.lock", "composer.lock", "gemfile.lock", "go.sum", "npm-shrinkwrap.json",
              "packages.lock.json", "flake.lock", "pdm.lock", "conda-lock.yml", "mix.lock", "pubspec.lock"}
GENERATED_SUFFIX = re.compile(r"(?i)(?:\.min\.(?:js|css|mjs)|\.map|\.lock|\.pyc|\.pyo|\.class|\.so|\.dll|\.dylib|\.exe|"
                              r"\.o|\.a|\.obj|\.wasm|\.whl|\.egg|\.jar|\.war|\.bundle\.js|\.chunk\.js|\.chunk\.css|"
                              r"[.-][0-9a-f]{8,}\.(?:js|css)|\.d\.ts|\.pb\.go|_pb2\.py|\.generated\.\w+)$")
SOURCE_SUFFIX = {".py", ".pyw", ".pyi", ".java", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rb", ".php",
                 ".cs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".kt", ".kts", ".scala", ".swift", ".sh",
                 ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".r", ".jl", ".m", ".pl", ".pm", ".lua", ".vue",
                 ".svelte", ".html", ".htm", ".css", ".scss", ".sass", ".less", ".dart", ".groovy", ".gradle", ".vb",
                 ".fs", ".ex", ".exs", ".erl", ".clj", ".hs", ".ml", ".sas", ".do", ".vbs", ".asp", ".aspx", ".jsp",
                 ".cshtml", ".razor", ".twig", ".jinja", ".j2", ".hbs", ".ejs", ".mustache", ".graphql", ".proto",
                 ".sql", ".psql", ".plsql", ".hql", ".tf"}
CONFIG_SUFFIX = {".env", ".ini", ".cfg", ".conf", ".config", ".yaml", ".yml", ".toml", ".properties", ".dtsx",
                 ".params", ".cnf", ".xml", ".plist", ".tfvars", ".hcl", ".service", ".timer", ".htaccess",
                 ".npmrc", ".pypirc", ".netrc", ".pgpass", ".kubeconfig", ".dtsconfig", ".conmgr", ".pbix",
                 ".json", ".jsonc", ".json5", ".editorconfig", ".gitconfig", ".pem", ".key", ".crt", ".pub", ".ppk"}
CONFIG_NAMES = {"dockerfile", "makefile", "procfile", "pg_hba.conf", "postgresql.conf", "my.cnf", "nginx.conf",
                "httpd.conf", "apache2.conf", ".htpasswd", ".htaccess", "crontab", "sudoers", "authorized_keys",
                "known_hosts", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".pgpass", ".netrc", ".git-credentials",
                "credentials", "config", "kubeconfig", ".npmrc", ".pypirc", ".dockerignore", "vagrantfile",
                "jenkinsfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
                "shadow", "passwd", "hosts", "environment", "cron"}
DATA_SUFFIX = {".dat", ".csv", ".tsv", ".xlsx", ".xlsm", ".xls", ".parquet", ".sqlite", ".sqlite3", ".db", ".duckdb",
               ".jsonl", ".ndjson", ".pkl", ".pickle", ".joblib", ".feather", ".arrow", ".avro", ".orc", ".dbf",
               ".mdb", ".accdb", ".sav", ".dta", ".rds", ".rdata", ".h5", ".hdf5", ".npy", ".npz", ".bak", ".dump",
               ".mdf", ".ldf", ".ibd", ".frm", ".myd", ".myi", ".wt", ".rdb", ".hl7", ".edi", ".x12", ".dcm"}
DOCUMENT_SUFFIX = {".pdf", ".docx", ".docm", ".pptx", ".pptm", ".doc", ".ppt", ".rtf", ".odt", ".eml", ".mbox",
                   ".msg", ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp", ".gif", ".txt"}
PROSE_SUFFIX = {".md", ".markdown", ".rst", ".adoc", ".asciidoc", ".tex", ".textile", ".org", ".wiki", ".svg",
                ".ipynb_checkpoints"}
LOG_SUFFIX = {".log", ".out", ".err", ".trace"}
LOG_NAME = re.compile(r"(?i)(?:sweep|results?|output|report|trace|transcript|history|audit)[^/]*\.json$|"
                      r"(?:^|[._-])log(?:s)?[._-][^/]*\.json$|\.log\.\d+$|^nohup\.out$|_history$|\.history$")
DATA_KINDS = {"CSV", "TSV", "Spreadsheet", "SQLite", "DuckDB", "Pickle strings", "Database strings", "Database rows",
              "Healthcare record", "DICOM", "JSON records"}
DOCUMENT_KINDS = {"PDF", "Office XML", "Email", "Image OCR", "Legacy Office"}


def minified(text: str) -> bool:
    sample = text[:200_000]
    lines = sample.count("\n") + 1
    return len(sample) > 2_000 and len(sample) / lines > 400


def base_role(path: str) -> str:
    location = PurePosixPath(path.replace(" / ", "/").lower())
    name = location.name
    parts = set(location.parts[:-1])
    if parts & GENERATED_DIRS or any(part.endswith(".egg-info") for part in parts):
        return GENERATED
    if name in LOCK_NAMES or GENERATED_SUFFIX.search(name):
        return GENERATED
    if name.endswith(".ipynb"):
        return NOTEBOOK_CODE
    if name == ".env" or name.startswith(".env") or name.endswith(".env") or name in CONFIG_NAMES:
        return CONFIG
    if LOG_NAME.search(name):
        return LOG
    suffix = location.suffix
    if suffix in LOG_SUFFIX:
        return LOG
    if suffix in DATA_SUFFIX:
        return DATA
    if suffix in SOURCE_SUFFIX:
        return SOURCE
    if suffix in CONFIG_SUFFIX or "sites-available" in parts or "sites-enabled" in parts or "conf.d" in parts:
        return CONFIG
    if suffix in DOCUMENT_SUFFIX:
        return DOCUMENT
    if suffix in PROSE_SUFFIX:
        return PROSE
    if not suffix:
        return CONFIG
    return CONFIG


def content_role(path: str, member: str, kind: str, text: str = "", records: int = 0) -> str:
    """Role of one extracted part. Archive members take the role of their own name."""
    name = member.rsplit(" / ", 1)[-1] if member and not re.match(r"^(?:Page|Table|MIME part|Entry|Git object) \d+$", member.rsplit(" / ", 1)[-1]) else path
    if member and re.search(r"(?:^|/)(?:xl|word|ppt|docProps|_rels)/", member):
        name = path
    role = base_role(name)
    if kind == "Notebook output":
        return NOTEBOOK_OUTPUT
    if kind == "Notebook code":
        return NOTEBOOK_CODE
    if kind == "Git history":
        return CONFIG
    if role == GENERATED:
        return GENERATED
    if kind in DATA_KINDS:
        return DATA
    if kind == "SQL dump":
        return DATA if records else SOURCE
    if kind in DOCUMENT_KINDS:
        return DOCUMENT
    if role in {SOURCE, PROSE, CONFIG, LOG} and text and minified(text):
        return GENERATED
    return role
