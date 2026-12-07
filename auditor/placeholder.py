"""Deterministic placeholder and real-value engine (v2 section 2).

Every judgment returns one of four verdicts with a short, value-free reason:

- ``real``: a value that looks operational.
- ``review``: plausible but uncertain; a model or the operator decides.
- ``placeholder``: example, template, test or fake data.
- ``not_sensitive``: not a value at all (identifier, reference, descriptive word).

The rule tables below are the single source of truth. ``tests/test_placeholder.py`` covers every
example in AGENT_PROMPT_V2.md section 2.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from datetime import date
from functools import lru_cache
from pathlib import Path, PurePosixPath

REAL, REVIEW, PLACEHOLDER, NOT_SENSITIVE = "real", "review", "placeholder", "not_sensitive"
VERDICTS = (REAL, REVIEW, PLACEHOLDER, NOT_SENSITIVE)
VISIBLE = {REAL, REVIEW}
STRENGTH = {REAL: 3, REVIEW: 2, PLACEHOLDER: 1, NOT_SENSITIVE: 0}


@dataclass(frozen=True)
class Judgment:
    verdict: str
    reason: str
    validator: str = ""

    @property
    def visible(self) -> bool:
        return self.verdict in VISIBLE


# Built-in false-positive check families the operator can switch off in Settings → False-positive rules.
# The worker sets DISABLED from the audit's tool settings before it scans; structural validity checks always run.
BUILTIN_CHECKS = {
    "test-paths": ("Test, example and documentation files",
                   "Values in test, fixture, mock, example, sample, demo and docs files, and in files such as "
                   ".env.example, are treated as placeholders or lowered to Needs review."),
    "placeholder-secrets": ("Placeholder credential values",
                            "Credential values such as changeme, your_api_key, xxxx, ${VAR} templates, or a value equal "
                            "to its own key name are treated as placeholders."),
    "example-identifiers": ("Published example identifiers",
                            "Published example SSNs (078-05-1120, 123-45-6789…), the 987-65-432x advertising range, "
                            "repeated or sequential digits, published test card numbers and 555 phone numbers are "
                            "treated as placeholders."),
    "example-emails": ("Example email addresses",
                       "Addresses at example.com, .test, .invalid and similar reserved domains, and local parts such "
                       "as test@, user@ or foo@ are treated as placeholders."),
}
DISABLED: set[str] = set()


def strongest(verdicts) -> str:
    return max(verdicts, key=STRENGTH.__getitem__, default=NOT_SENSITIVE)


# ---------------------------------------------------------------------------
# Path context
# ---------------------------------------------------------------------------

TEST_DIRS = {"test", "tests", "testing", "__tests__", "spec", "specs", "fixture", "fixtures", "mock", "mocks",
             "__mocks__", "example", "examples", "sample", "samples", "doc", "docs", "demo", "demos", "seed",
             "seeds", "testdata", "test_data", "e2e"}
TEST_NAME = re.compile(r"(?i)(?:^test_|_test\.|\.test\.|\.spec\.|^conftest\.py$|\.example$|\.sample$|\.template$|"
                       r"\.dist$|[._-]example\.|[._-]sample\.|^example[._-]|^sample[._-])")
EXAMPLE_FILE = re.compile(r"(?i)(?:\.example$|\.sample$|\.template$|\.tmpl$|\.dist$|\.env\.[a-z0-9_-]*example"
                          r"|[._-]example(?:\.[a-z0-9]+)?$|[._-]sample(?:\.[a-z0-9]+)?$|^example\.env$)")


def test_path(path: str) -> bool:
    """Files under test-like directories or with test-like names lower confidence (never auto-hide)."""
    if "test-paths" in DISABLED:
        return False
    parts = PurePosixPath(path.replace(" / ", "/")).parts
    return bool(any(part.lower() in TEST_DIRS for part in parts[:-1]) or (parts and TEST_NAME.search(parts[-1])))


def example_file(path: str) -> bool:
    if "test-paths" in DISABLED:
        return False
    name = PurePosixPath(path.replace(" / ", "/")).name
    return bool(EXAMPLE_FILE.search(name))


# ---------------------------------------------------------------------------
# Words and entropy
# ---------------------------------------------------------------------------

BUILTIN_WORDS = {
    "admin", "administrator", "access", "account", "api", "app", "application", "auth", "bearer", "basic", "client",
    "code", "config", "connection", "credential", "credentials", "data", "database", "default", "demo", "dev",
    "development", "dummy", "example", "fake", "field", "form", "guest", "hidden", "id", "input", "key", "local",
    "login", "master", "my", "new", "next", "none", "null", "old", "page", "pass", "passkey", "passphrase",
    "password", "pwd", "private", "prod", "production", "public", "refresh", "replace", "required", "reset",
    "root", "sample", "secret", "secrets", "server", "service", "session", "staging", "string", "system", "temp",
    "test", "text", "token", "tokens", "type", "update", "user", "username", "value", "your", "here", "me",
    "this", "that", "with", "change", "set", "get", "name", "the", "a", "an", "of", "for", "to", "in", "and",
    "invalid", "valid", "wrong", "correct", "good", "bad", "hello", "world", "foo", "bar", "baz", "qux", "abc",
    "xyz", "letmein", "welcome", "qwerty", "monkey", "dragon", "sunshine", "iloveyou", "princess", "football",
}


@lru_cache(maxsize=1)
def dictionary() -> frozenset[str]:
    words = set(BUILTIN_WORDS)
    for candidate in (Path("/usr/share/dict/american-english"), Path("/usr/share/dict/words")):
        try:
            with candidate.open(encoding="utf-8", errors="ignore") as stream:
                for line in stream:
                    word = line.strip()
                    if word.isascii() and word.isalpha() and len(word) >= 2 and "'" not in word:
                        words.add(word.casefold())
            break
        except OSError:
            continue
    return frozenset(words)


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def char_classes(value: str) -> int:
    return sum(bool(re.search(pattern, value)) for pattern in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))


SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiopasdfghjklzxcvbnm", "9876543210")


def sequential(value: str) -> bool:
    lowered = value.casefold()
    if len(lowered) < 4:
        return False
    return any(lowered in sequence * 2 for sequence in SEQUENCES)


def word_parts(value: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", value)
    return [part for part in re.split(r"[\s_\-.:/]+", spaced.casefold()) if part]


def descriptive_words(value: str) -> bool:
    """True when a letters-only value is composed of dictionary words (an identifier or label, not a secret)."""
    if not re.fullmatch(r"[A-Za-z][A-Za-z _\-.]*", value):
        return False
    words = dictionary()
    parts = word_parts(value)
    return bool(parts) and all(part in words or len(part) <= 2 for part in parts)


def low_entropy(value: str) -> bool:
    distinct = len(set(value))
    return distinct <= 3 or sequential(value) or entropy(value) * len(value) < 20


# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------

PLACEHOLDER_SECRETS = {
    "pwd", "pass", "password", "passwd", "passkey", "passphrase", "user", "username", "admin", "root", "test",
    "testing", "secret", "changeme", "change_me", "change-me", "default", "todo", "#todo", "tbd", "none", "null",
    "nil", "undefined", "empty", "minioadmin", "postgres", "guest", "replace_me", "replaceme", "redacted",
    "removed", "hidden", "masked", "dummy", "fake", "sample", "example", "placeholder", "secret123", "password1",
    "password123", "admin123", "letmein", "welcome", "qwerty", "123456", "12345678", "123456789", "1234567890",
    "abc123", "foobar", "foo", "bar", "mysecret", "mypassword", "yourpassword", "your-password", "supersecret",
    "super-secret", "s3cr3t", "p@ssw0rd", "p@ssword", "passw0rd", "xxx", "token", "apikey", "api_key", "key",
    "mytoken", "sa", "oracle", "mysql", "rabbitmq", "elastic", "kibana", "grafana", "airflow", "jupyter",
}
PLACEHOLDER_PATTERNS = [
    (re.compile(r"(?i)^x{3,}$|^[x*•#.\-_]{3,}$|^\*+$|redacted|^\*{3,}|\*{3,}$"), "masked or filler characters"),
    (re.compile(r"(?i)^#?\s*(?:todo|tbd|fixme|tba)\b"), "TODO marker"),
    (re.compile(r"(?i)^(?:your|my|the|enter|insert|put|add)[_\- ]?.*(?:here|key|token|secret|password|value)$"), "your-value-here template"),
    (re.compile(r"(?i)^your[_\-]"), "your-value-here template"),
    (re.compile(r"(?i)(?:^|[_\-])replace[_\-]?me(?:$|[_\-])|^replace[_\-]with"), "REPLACE_ME template"),
    (re.compile(r"^<[^<>]{1,80}>$"), "angle-bracket template"),
    (re.compile(r"^\[[^\[\]]{1,80}\]$"), "bracket template"),
    (re.compile(r"(?i)^(?:example|dummy|fake|sample|mock|test|demo|placeholder)"), "example, dummy, fake or sample prefix"),
    (re.compile(r"(?i)(?:^|[_\-])(?:test|dummy|fake|sample|example|mock)(?:[_\-]?(?:token|key|secret|password|pass|pwd))?$"), "test token suffix"),
    (re.compile(r"(?i)-test-token$|_test_token$|^test[_\-]"), "test token"),
    (re.compile(r"(?i)^(?:not[_\-]?(?:a|the)?[_\-]?(?:real|secret|set)|unset|notset|disabled|n/?a)$"), "explicitly not set"),
    (re.compile(r"(?i)^(?:secret|password|token|key|pass|admin|user)[_\-]?[0-9]{0,4}$"), "generic word with digits"),
    (re.compile(r"(?i)^(?:super)?[_\-]?secret[_\-]?(?:key|value|password)?[_\-]?[0-9]*$"), "generic secret word"),
    (re.compile(r"(?i)^(?:changeme|change[_\-]this|change[_\-]me)"), "change-me template"),
]
TEMPLATE_REFERENCE = re.compile(
    r"\$\{[^}]*\}|\$\([^)]*\)|\{\{[^}]*\}\}|%\([A-Za-z_][A-Za-z0-9_]*\)[sd]|^\$[A-Za-z_][A-Za-z0-9_]*$|"
    r"^%[A-Za-z_][A-Za-z0-9_]*%$|\$[A-Z_][A-Z0-9_]{2,}|\$PWD|\$HOME|\{[A-Za-z_][A-Za-z0-9_.]*\}|\{\d*\}|%s|<%=|#\{[^}]*\}|@\{[^}]*\}|"
    r"(?i:process\.env|os\.environ|getenv|\benv\(|secretkeyref|valuefrom|vault:|secret://|arn:aws:secretsmanager)")
VENDOR_KEYS = [
    ("aws-access-key", re.compile(r"\b((?:AKIA|ASIA)[A-Z0-9]{16})\b")),
    ("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("slack-token", re.compile(r"\b(xox[baprse]-[A-Za-z0-9-]{10,})\b")),
    ("stripe-live-key", re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b")),
    ("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("openai-key", re.compile(r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{40,})\b")),
    ("anthropic-key", re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{40,})\b")),
    ("gitlab-token", re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20,})\b")),
    ("sendgrid-key", re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b")),
    ("twilio-key", re.compile(r"\b(SK[0-9a-f]{32})\b")),
    ("npm-token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    ("huggingface-token", re.compile(r"\b(hf_[A-Za-z0-9]{34,40})\b")),
    ("azure-storage-key", re.compile(r"AccountKey=([A-Za-z0-9+/]{86}==)")),
]
VENDOR_EXAMPLES = {
    "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "AKIAI44QH8DHBEXAMPLE",
    "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY", "ASIAIOSFODNN7EXAMPLE",
    "xoxb-not-a-real-token-this-will-not-work", "sk_live_4eC39HqLyjWDarjtT1zdp7dc",
    "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "AIzaSyDdI0hCZtE6vySjMm-WEfRq3CPzqKqqsHI",
}
AWS_SECRET = re.compile(r"(?<![A-Za-z0-9/+])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])")
KNOWN_DEFAULTS = {
    # Vendor defaults that work out of the box when a template is deployed unchanged.
    "minioadmin": "MinIO default credential",
    "guest": "RabbitMQ default credential",
    "changeme": "Elastic default credential",
}


def vendor_key(value: str) -> tuple[str, bool] | None:
    for kind, pattern in VENDOR_KEYS:
        match = pattern.search(value)
        if match:
            token = match[1]
            example = token in VENDOR_EXAMPLES or "EXAMPLE" in token or re.search(r"(?i)x{8,}|0{12,}|(?:fake|dummy|test|sample)", token) is not None
            return kind, bool(example)
    return None


def secret_placeholder(value: str, key: str = "") -> str | None:
    """Return the reason a credential value is a placeholder, or None."""
    stripped = value.strip().strip("'\"`")
    folded = stripped.casefold()
    if not stripped:
        return "empty value"
    if "placeholder-secrets" not in DISABLED:
        if folded in PLACEHOLDER_SECRETS:
            return "listed placeholder value"
        for pattern, reason in PLACEHOLDER_PATTERNS:
            if pattern.search(stripped):
                return reason
        normalized_key = re.sub(r"[^a-z0-9]", "", key.casefold())
        normalized_value = re.sub(r"[^a-z0-9]", "", folded)
        if normalized_value and (normalized_value == normalized_key or (normalized_key.endswith(normalized_value) and len(normalized_value) >= 3)):
            return "value equals its key name"
    if len(stripped) < 8 and vendor_key(stripped) is None:
        return "shorter than 8 characters"
    if folded in dictionary():
        return "dictionary word"
    if low_entropy(stripped):
        return "low entropy for its length"
    return None


SELF_DESCRIBING = {"secret", "secrets", "password", "passwd", "test", "testing", "fake", "dummy", "example", "sample",
                   "placeholder", "changeme", "redacted", "mock", "demo", "todo", "xxx", "notreal", "invalid", "bogus",
                   "pass", "pwd", "token", "credential", "marker", "unit", "fixture", "stub", "foo", "bar"}


def judge_secret(value: str, key: str = "", path: str = "", *, role: str = "config") -> Judgment:
    """Judge a literal credential value that was assigned to a secret-like key."""
    stripped = value.strip().strip("'\"`")
    if TEMPLATE_REFERENCE.search(stripped):
        return Judgment(NOT_SENSITIVE, "template or environment reference")
    vendor = vendor_key(stripped)
    if vendor:
        kind, example = vendor
        if example:
            return Judgment(PLACEHOLDER, "vendor's published example key", kind)
        return Judgment(REAL, "vendor-format key", kind)
    reason = secret_placeholder(stripped, key)
    if reason:
        return Judgment(PLACEHOLDER, reason)
    components = [part for part in re.split(r"[_\-./:@ ]+", stripped.casefold()) if part]
    if len(components) >= 2 and SELF_DESCRIBING.intersection(components):
        return Judgment(PLACEHOLDER, "self-describing placeholder (names itself secret, test or example)")
    if descriptive_words(stripped):
        return Judgment(NOT_SENSITIVE, "descriptive identifier, not a secret value")
    if re.fullmatch(r"[a-z]{3,24}[,;:.]?", stripped) or re.fullmatch(r"[a-z]+(?: [a-z]+)+[,;.]?", stripped):
        return Judgment(NOT_SENSITIVE, "plain lowercase word, not a secret value")
    if re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+", stripped) and not re.search(r"\d{3,}", stripped):
        return Judgment(NOT_SENSITIVE, "snake_case identifier")
    if re.fullmatch(r"[A-Z][a-z]+(?:[A-Z][a-z0-9]*)+", stripped) or re.fullmatch(r"[a-z]+(?:[A-Z][a-z0-9]*)+", stripped):
        return Judgment(NOT_SENSITIVE, "camelCase identifier")
    if re.fullmatch(r"[A-Za-z]+(?:[-_.][A-Za-z]+)*[-_.]\d{1,3}", stripped):
        return Judgment(NOT_SENSITIVE, "sequenced identifier such as name-1")
    if re.fullmatch(r"[a-z][a-z0-9]*(?:[.\-][a-z0-9]+)+", stripped) and not re.search(r"\d{4,}", stripped) and all(
            part in dictionary() or len(part) <= 3 for part in re.split(r"[.\-]", stripped)):
        return Judgment(NOT_SENSITIVE, "dotted or hyphenated identifier")
    if re.fullmatch(r"[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+(?::r[ow])?", stripped) and all(
            not (len(part) >= 20 and entropy(part) > 4) for part in stripped.split("/")):
        return Judgment(NOT_SENSITIVE, "secret-store path or file reference")
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+(?:\(\))?", stripped):
        return Judgment(NOT_SENSITIVE, "attribute or module reference")
    if re.fullmatch(r"(?:https?|file)://\S+|/[\w./-]+(?::r[ow])?|[A-Za-z]:\\\S*|\.{1,2}/[\w./-]+", stripped):
        return Judgment(NOT_SENSITIVE, "URL or file path, not a credential")
    if test_path(path) or example_file(path):
        return Judgment(REVIEW, "real-looking value in a test, example or documentation file")
    strong = (len(stripped) >= 12 and char_classes(stripped) >= 3) or (len(stripped) >= 20 and entropy(stripped) >= 3.5)
    if strong:
        return Judgment(REAL, "high-entropy literal credential")
    return Judgment(REVIEW, "literal credential of uncertain strength")


def private_key_has_body(block: str) -> bool:
    """A private-key block is real only when there is base64 material between BEGIN and END."""
    body = re.sub(r"-----(?:BEGIN|END)[^-]*-----", "", block)
    body = re.sub(r"(?im)^(?:Proc-Type|DEK-Info|Comment):.*$", "", body)
    material = re.sub(r"[^A-Za-z0-9+/=]", "", body)
    if len(material) < 64:
        return False
    return not low_entropy(material[:256]) and not re.search(r"(?i)(?:x{16,}|\.{8,}|your|example|placeholder|redacted)", body)


PLACEHOLDER_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "db", "database", "host", "hostname", "server",
                     "postgres", "mysql", "redis", "mongo", "mongodb", "example", "your-host", "yourhost", "dbhost",
                     "db-host", "my-host", "myhost", "x", "xxx"}
DOC_NETWORKS = ("192.0.2.", "198.51.100.", "203.0.113.", "2001:db8:", "2001:0db8:")
URL_PARTS = re.compile(
    r"^(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]{1,24})://(?P<user>[^\s:/@]*):(?P<password>[^\s@/]*)@(?P<host>\[[^\]]+\]|[^\s:/?#@]+)")


def placeholder_host(host: str) -> bool:
    host = host.strip("[]").casefold()
    return (host in PLACEHOLDER_HOSTS or host.startswith(DOC_NETWORKS) or host.startswith("example.")
            or host.endswith((".example", ".test", ".invalid", ".localhost", ".local", ".example.com", ".example.org",
                              ".example.net"))
            or host in {"example.com", "example.org", "example.net"} or bool(TEMPLATE_REFERENCE.search(host))
            or re.fullmatch(r"[a-z]+", host) is not None and host in dictionary())


def judge_connection_url(url: str, path: str = "", *, assembled: bool = False) -> Judgment:
    if assembled or TEMPLATE_REFERENCE.search(url):
        return Judgment(NOT_SENSITIVE, "URL assembled from variables")
    match = URL_PARTS.match(url)
    if not match:
        return Judgment(NOT_SENSITIVE, "no embedded credential")
    from urllib.parse import unquote

    host, password = match["host"], unquote(match["password"])
    if placeholder_host(host) or (host.split(".")[0].casefold() in PLACEHOLDER_HOSTS and (test_path(path) or example_file(path))):
        return Judgment(PLACEHOLDER, "placeholder or local host")
    components = [part for part in re.split(r"[_\-./:@ ]+", password.casefold()) if part]
    reason = secret_placeholder(password, match["user"]) or (
        "self-describing placeholder password" if len(components) >= 2 and SELF_DESCRIBING.intersection(components) else None)
    if reason:
        return Judgment(PLACEHOLDER, "placeholder password: " + reason)
    if test_path(path) or example_file(path):
        return Judgment(REVIEW, "real-looking connection URL in a test, example or documentation file")
    return Judgment(REAL, "connection URL with a literal password to a real-looking host")


# ---------------------------------------------------------------------------
# Literal extraction from source and configuration lines
# ---------------------------------------------------------------------------

IDENTIFIER_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,79}")
SECRET_WORD = re.compile(r"(?i)password|passwd|passphrase|passkey|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|"
                         r"private[_\-]?key|client[_\-]?secret|auth[_\-]?key|credential|conn(?:ection)?[_\-]?str")


NON_SECRET_SUFFIX = re.compile(
    r"(?i)(?:url|uri|endpoint|path|file|filename|dir|name|type|id|length|len|count|limit|max|min|env|var|field|"
    r"label|prompt|hint|policy|regex|pattern|header|expiry|expires|expiration|ttl|timeout|enabled|required|hash|"
    r"hashed|salt|reset|confirm|confirmation|input|form|placeholder|display|message|error|class|style|icon|mode|"
    r"provider|issuer|audience|scope|scopes|algorithm|alg|format|size|index|tokens|tokenizer|tokenize|usage|"
    r"budget|location|store|manager|service|handler|helper|validator|strength|rotation|version|kind|source|ref|"
    r"db|database|revision|sha|digest|commit|checksum|marker|getter|setter|factory|provider|cls|key_?file|"
    r"timestamp|created|updated|at|by|status|state|flag|option|options|param|params|arg|args|class|schema|model)$")
COMMENT = re.compile(r"^\s*(?:#|//|--|/\*|\*|;|<!--|rem\s|')")
QUOTED = re.compile(r"""^(?P<prefix>[rRbBuUfF]{0,2})(?P<quote>\"\"\"|'''|"|'|`)""")


@dataclass(frozen=True)
class Assignment:
    key: str
    value: str
    start: int
    end: int
    quoted: bool


SECRET_COMPONENTS = {"password", "passwd", "passphrase", "passkey", "pwd", "pass", "secret", "secrets", "token",
                     "apikey", "credential", "credentials", "pat"}
KEY_PREFIXES = {"api", "access", "private", "secret", "auth", "client", "signing", "encryption", "master", "service",
                "account", "storage", "subscription", "app", "admin", "session", "jwt", "hmac", "license"}


def secret_key_name(name: str) -> bool:
    words = re.split(r"[_\-.]", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name))
    lowered_words = [word.casefold() for word in words if word]
    if not any(word in SECRET_COMPONENTS or (word == "key" and index and lowered_words[index - 1] in KEY_PREFIXES)
               for index, word in enumerate(lowered_words)):
        return False
    last = words[-1] if words else name
    if NON_SECRET_SUFFIX.fullmatch(last) and not re.fullmatch(r"(?i)key|token|secret|password|pwd|passwd", last):
        return False
    lowered = name.casefold()
    if re.search(r"(?i)(?:^|_)(?:max|num|total|input|output|prompt|completion|cached|reasoning)_?tokens?$", name):
        return False
    if lowered.startswith(("is_", "has_", "use_", "enable", "disable", "show_", "get", "set", "validate", "check", "verify", "generate", "create", "refresh_", "reset_")):
        return False
    return True


def quoted_literal(rest: str) -> tuple[str, bool, int] | None:
    """Return (value, interpolated, consumed) for a leading string literal."""
    match = QUOTED.match(rest)
    if not match:
        return None
    quote = match["quote"]
    prefix = match["prefix"].lower()
    body_start = match.end()
    end = rest.find(quote, body_start)
    while end > 0 and quote in {'"', "'"} and rest[end - 1] == "\\" and rest[end - 2:end] != "\\\\":
        end = rest.find(quote, end + 1)
    if end < 0:
        return None
    value = rest[body_start:end]
    interpolated = ("f" in prefix or (quote == "`" and "${" in value) or bool(re.search(r"\{[A-Za-z_][A-Za-z0-9_.]*\}", value) and "f" in prefix))
    return value, interpolated, end + len(quote)


def assignments(line: str, role: str) -> list[Assignment]:
    """Extract literal values assigned to secret-like keys.

    Source code yields quoted literals only. Configuration also yields unquoted values. Identifiers, calls,
    attribute access, subscripts, environment lookups, templates, f-strings, annotations and keyword arguments that
    pass a variable never yield a value.
    """
    if role in {"source", "notebook-code"} and COMMENT.match(line):
        return []
    found = []
    if not SECRET_WORD.search(line):
        return found
    for match in IDENTIFIER_TOKEN.finditer(line[:20_000]):
        key = match[0].rstrip(".-")
        if not SECRET_WORD.search(key) or not secret_key_name(key):
            continue
        if match.start() > 0 and line[match.start() - 1].isalnum():
            continue
        if line[max(0, match.start() - 2):match.start()] in {"${", "$("} or line[max(0, match.start() - 1):match.start()] == "%":
            continue
        position = match.start() + len(key)
        # Allow a closing quote after a quoted key: "password": "x"
        while position < len(line) and line[position] in "\"'`]":
            if line[position] == "]":
                break
            position += 1
        rest = line[position:]
        sep = re.match(r"\s*(?P<sep>:=|=>|==|!=|===|=|:)\s*", rest)
        if not sep or sep["sep"] in {"==", "!=", "===", "=>"}:
            continue
        before = line[match.start() - 1] if match.start() > 0 else ""
        if sep["sep"] == "=" and before and before in "!<>=":
            continue
        rest = rest[sep.end():]
        offset = position + sep.end()
        if sep["sep"] == ":" and role in {"source", "notebook-code", "prose"}:
            # A type annotation: password: str = "x" or password: Optional[str]
            annotation = re.match(r"[A-Za-z_][\w\[\], .|]{0,60}?=\s*", rest)
            if annotation and not rest.lstrip().startswith(("'", '"')):
                offset += annotation.end()
                rest = rest[annotation.end():]
            elif not rest.lstrip().startswith(("'", '"', "`")):
                continue
        literal = quoted_literal(rest)
        if literal:
            value, interpolated, consumed = literal
            if interpolated:
                continue
            after = rest[consumed:].lstrip()
            if after.startswith(("+", "%", ".format", "[", ".")) and role in {"source", "notebook-code"}:
                continue
            found.append(Assignment(key, value, offset, offset + consumed, True))
            continue
        if role in {"source", "notebook-code", "generated", "prose", "notebook-output", "data"}:
            continue
        value_match = re.match(r"([^\s#;,'\"{}<>()\[\]]+(?:<[^<>\s]{1,40}>)?|<[^<>\s]{1,60}>)", rest)
        if not value_match:
            if rest.strip() == "" and role == "config":
                continue
            continue
        value = value_match[1]
        found.append(Assignment(key, value, offset, offset + value_match.end(), False))
    return found


# ---------------------------------------------------------------------------
# SSNs
# ---------------------------------------------------------------------------

SSN_EXAMPLES = {"078-05-1120", "219-09-9999", "123-45-6789", "457-55-5462", "001-01-0001"}
SSN_LABEL = re.compile(r"(?i)\b(?:ssn|ss#|ssn#|soc(?:ial)?[ _\-]?sec(?:urity)?(?:[ _\-]?(?:no|num|number|#))?|"
                       r"social[ _\-]security|taxpayer[ _\-]id|tin)\b")


def ssn_structure(value: str) -> str | None:
    digits = re.sub(r"\D", "", value)
    if len(digits) != 9:
        return "not nine digits"
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    if area in {"000", "666"} or area.startswith("9"):
        return "invalid area number"
    if group == "00":
        return "invalid group number"
    if serial == "0000":
        return "invalid serial number"
    return None


def judge_ssn(value: str, labeled: bool, path: str = "") -> Judgment:
    digits = re.sub(r"\D", "", value)
    formatted = f"{digits[:3]}-{digits[3:5]}-{digits[5:]}" if len(digits) == 9 else value
    invalid = ssn_structure(value)
    if invalid:
        return Judgment(PLACEHOLDER, invalid, "invalid structure")
    examples = "example-identifiers" not in DISABLED
    if examples and formatted in SSN_EXAMPLES:
        return Judgment(PLACEHOLDER, "known published example", "known example")
    if examples and 987654320 <= int(digits) <= 987654329:
        return Judgment(PLACEHOLDER, "advertising range 987-65-4320 to 4329", "known example")
    if examples and len(set(digits)) == 1:
        return Judgment(PLACEHOLDER, "single repeated digit", "known example")
    if examples and (sequential(digits) or sequential(digits[:-1]) or digits in "01234567890123456789" or digits in "98765432109876543210"):
        return Judgment(PLACEHOLDER, "sequential digits", "known example")
    if test_path(path):
        return Judgment(PLACEHOLDER if not labeled else REVIEW, "SSN-shaped value in a test, fixture or documentation file",
                        "structurally valid")
    if labeled:
        return Judgment(REAL, "structurally valid SSN with SSN context", "structurally valid")
    return Judgment(REVIEW, "structurally valid SSN pattern without SSN context", "structurally valid")


# ---------------------------------------------------------------------------
# Payment cards
# ---------------------------------------------------------------------------

TEST_CARDS = {
    # Stripe
    "4242424242424242", "4000056655665556", "5555555555554444", "2223003122003222", "5200828282828210",
    "5105105105105100", "378282246310005", "371449635398431", "6011111111111117", "6011000990139424",
    "3056930009020004", "36227206271667", "3566002020360505", "6200000000000005", "4000002500003155",
    "4000000000000002", "4000000000009995", "4000000000000077", "4000000000000341", "4000000000003220",
    "4000002760003184", "4000008260003178", "4100000000000019", "4000000000000101", "4000000000000069",
    "4000000000000127", "4000000000000119", "4242424242424241",
    # Braintree
    "4111111111111111", "4005519200000004", "4009348888881881", "4012000033330026", "4012000077777777",
    "4012888888881881", "4217651111111119", "4500600000000061", "5431111111111111", "5555555555554444",
    "2223000048400011", "378734493671000", "371449635398431", "6011000991300009", "3530111333300000",
    "4000111111111115", "5105105105105100", "6304000000000000",
    # Adyen
    "4111111145551142", "4988438843884305", "4166676667666746", "4646464646464644", "4000620000000007",
    "4000060000000006", "4917610000000000", "5136333333333335", "5454545454545454", "5555444433331111",
    "5577000055770004", "5100290029002909", "2222400070000005", "370000000000002", "370000000100018",
    "6011601160116611", "6445644564456445", "3600666633330004", "36006666333344",
    # Others widely used in documentation
    "4012888888881881", "4222222222222", "5019717010103742", "4917300800000000", "6331101999990016",
}
CARD_LABEL = re.compile(r"(?i)\b(?:card|cc|ccn|pan|credit|debit|visa|mastercard|amex|discover|card[ _\-]?(?:no|num|number)|"
                        r"payment)\b")
GROUPED_CARD = re.compile(r"^\d{4}([ \-])\d{4}\1\d{4}\1\d{4}$|^\d{4}([ \-])\d{6}\2\d{5}$")


def luhn(digits: str) -> bool:
    if not digits.isdigit() or not 12 <= len(digits) <= 19:
        return False
    total = 0
    for index, character in enumerate(reversed(digits)):
        n = int(character)
        if index % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def card_network(digits: str) -> str | None:
    length = len(digits)
    if digits.startswith("4") and length in (13, 16, 19):
        return "Visa"
    if (51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720) and length == 16:
        return "Mastercard"
    if digits[:2] in {"34", "37"} and length == 15:
        return "Amex"
    if (digits.startswith(("6011", "65")) or 644 <= int(digits[:3]) <= 649) and length == 16:
        return "Discover"
    return None


def judge_card(raw: str, context: bool, path: str = "") -> Judgment | None:
    """Return None when the digits are not a card candidate at all (most digit runs)."""
    digits = re.sub(r"[ \-]", "", raw)
    if not digits.isdigit():
        return None
    network = card_network(digits)
    if not network or not luhn(digits):
        return None
    if "example-identifiers" not in DISABLED and (digits in TEST_CARDS or len(set(digits)) <= 2):
        return Judgment(PLACEHOLDER, "published test card number", f"{network}; Luhn valid")
    grouped = bool(GROUPED_CARD.match(raw.strip()))
    if not (context or grouped):
        return None
    if test_path(path):
        return Judgment(REVIEW, "card number in a test, fixture or documentation file", f"{network}; Luhn valid")
    return Judgment(REAL, "card number with network prefix, length, checksum and card context", f"{network}; Luhn valid")


# ---------------------------------------------------------------------------
# Phones and emails
# ---------------------------------------------------------------------------

PLACEHOLDER_EMAIL_DOMAINS = re.compile(r"(?i)(?:^|\.)(?:example\.[a-z.]+|[a-z0-9-]+\.example|[a-z0-9.-]+\.(?:test|invalid|example|localhost|local)|"
                                       r"example|localhost|test\.com|email\.com|domain\.com|yourdomain\.[a-z]+|"
                                       r"yourcompany\.[a-z]+|company\.com|acme\.[a-z]+|mail\.com|foo\.[a-z]+|bar\.[a-z]+)$")
PLACEHOLDER_LOCAL = re.compile(r"(?i)^(?:test|tester|testing|user|username|users?\d*|foo|bar|baz|example|sample|dummy|fake|"
                               r"john\.?doe|jane\.?doe|johndoe|janedoe|someone|somebody|me|you|your\.?name|yourname|"
                               r"name|first\.?last|firstname\.?lastname|email|mail|address|abc|xyz|demo|placeholder|"
                               r"nobody|null|none|x+|a|b|c)\d*$")
NOT_PERSONAL_DOMAINS = re.compile(r"(?i)(?:^|\.)(?:users\.noreply\.github\.com|noreply\.github\.com|github\.com|"
                                  r"gserviceaccount\.com|iam\.gserviceaccount\.com|amazonaws\.com|sentry\.io|"
                                  r"python\.org|apache\.org|w3\.org|schema\.org|googlegroups\.com)$")
DEFAULT_ROLE_LOCAL = {"support", "noreply", "no-reply", "donotreply", "do-not-reply", "info", "admin", "administrator",
                      "help", "helpdesk", "contact", "security", "privacy", "webmaster", "postmaster", "hostmaster",
                      "abuse", "sales", "hr", "it", "ops", "devops", "team", "office", "billing", "accounts", "feedback",
                      "notifications", "alerts", "service", "services", "root", "mailer-daemon", "careers", "jobs",
                      "press", "media", "marketing", "legal", "compliance", "dpo", "servicedesk", "system", "bot"}
EMAIL = re.compile(r"(?i)(?<![A-Z0-9._%+-])([A-Z0-9._%+-]{1,64})@([A-Z0-9-]{1,63}(?:\.[A-Z0-9-]{1,63})*\.[A-Z]{2,24})(?![A-Z0-9-])")


def judge_email(address: str, allowlist: dict | None = None) -> Judgment:
    allowlist = allowlist or {}
    local, _, domain = address.rpartition("@")
    local_folded, domain_folded = local.casefold(), domain.casefold()
    if "example-emails" not in DISABLED and PLACEHOLDER_EMAIL_DOMAINS.search(domain_folded):
        return Judgment(PLACEHOLDER, "example or reserved domain")
    if "example-emails" not in DISABLED and PLACEHOLDER_LOCAL.match(local_folded):
        return Judgment(PLACEHOLDER, "example-style local part")
    roles = set(allowlist.get("role_local_parts", DEFAULT_ROLE_LOCAL))
    if re.search(r"(?:^|[._-])(?:bot|svc|service|daemon|automation|robot|system)(?:[._-]|\d|$)", local_folded):
        return Judgment(NOT_SENSITIVE, "bot or service account")
    if local_folded in roles or local_folded.split("+")[0] in roles:
        return Judgment(NOT_SENSITIVE, "organization role address on the allowlist")
    if domain_folded in {d.casefold() for d in allowlist.get("allowed_addresses_domains", [])}:
        return Judgment(NOT_SENSITIVE, "allowlisted domain")
    if address.casefold() in {a.casefold() for a in allowlist.get("allowed_addresses", [])}:
        return Judgment(NOT_SENSITIVE, "allowlisted address")
    if NOT_PERSONAL_DOMAINS.search(domain_folded):
        return Judgment(NOT_SENSITIVE, "service or project address")
    return Judgment(REAL, "personal or employee address")


PHONE = re.compile(r"(?<![\d.])(?:\+?1[ .\-]?)?(?:\(([2-9]\d{2})\)\s?|([2-9]\d{2})[ .\-])(\d{3})[ .\-](\d{4})(?![\d.])")


def judge_phone(value: str) -> Judgment:
    digits = re.sub(r"\D", "", value)[-10:]
    exchange = digits[:3] if len(digits) == 7 else digits[3:6]
    if "example-identifiers" in DISABLED:
        return Judgment(REAL, "telephone number")
    if exchange == "555":
        return Judgment(PLACEHOLDER, "555 fictional exchange")
    if len(set(digits)) <= 2 or sequential(digits) or sequential(digits[3:]):
        return Judgment(PLACEHOLDER, "repeated or sequential digits")
    return Judgment(REAL, "telephone number")


# ---------------------------------------------------------------------------
# Names
# ---------------------------------------------------------------------------

PLACEHOLDER_NAMES = re.compile(
    r"(?i)^(?:(?:john|jane|baby|richard|mary)\s+(?:q\.?\s+)?(?:doe|roe|public)|j\.?\s*doe|test(?:\s+|_)?(?:patient|person|user|name|"
    r"subject|member|case)\s*\d*|(?:patient|person|user|member|subject|name|client|customer|employee)[\s_\-#]*\d+|"
    r"foo\s+bar|first\s+last|firstname\s+lastname|first\s+name\s+last\s+name|fake\s+name|sample\s+(?:patient|name)|"
    r"example\s+(?:patient|name|user)|placeholder\s+name|lorem\s+ipsum|anonymous|unknown|n/?a|none|null|test|"
    r"name\d*|mickey\s+mouse|donald\s+duck|homer\s+simpson|alice|bob|alice\s+\w+|bob\s+\w+|john\s+smith|jane\s+smith)$")


@lru_cache(maxsize=1)
def faker_names() -> tuple[frozenset[str], frozenset[str]]:
    try:
        from faker.providers.person.en_US import Provider
    except ImportError:
        return frozenset(), frozenset()
    first = {name.casefold() for name in Provider.first_names}
    last = {name.casefold() for name in Provider.last_names}
    return frozenset(first), frozenset(last)


def judge_name(value: str) -> Judgment:
    text = " ".join(value.split())
    if not text:
        return Judgment(NOT_SENSITIVE, "empty")
    if PLACEHOLDER_NAMES.match(text):
        return Judgment(PLACEHOLDER, "placeholder name")
    if re.search(r"\d", text):
        return Judgment(PLACEHOLDER, "name with digits")
    words = [w for w in re.split(r"[\s,^]+", text) if w]
    if len(words) < 2:
        return Judgment(REVIEW, "single name token")
    return Judgment(REVIEW, "person name")


def judge_name_column(values: list[str]) -> Judgment:
    """Judge a name column as a whole: synthetic columns repeat, follow patterns, or come only from Faker lists."""
    cleaned = [" ".join(v.split()) for v in values if v and v.strip()]
    if not cleaned:
        return Judgment(NOT_SENSITIVE, "empty column")
    placeholders = sum(judge_name(v).verdict == PLACEHOLDER for v in cleaned)
    if placeholders / len(cleaned) >= 0.8:
        return Judgment(PLACEHOLDER, "names follow placeholder patterns")
    distinct = len(set(v.casefold() for v in cleaned))
    if len(cleaned) >= 20 and distinct / len(cleaned) < 0.1:
        return Judgment(PLACEHOLDER, "names repeat heavily")
    first, last = faker_names()
    tokens = [token.casefold().strip(".,^") for v in cleaned for token in re.split(r"[\s,^]+", v) if token.strip(".,^")]
    if first and tokens and len(cleaned) >= 10:
        listed = sum(token in first or token in last for token in tokens) / len(tokens)
        if listed >= 0.995:
            return Judgment(PLACEHOLDER, "all names come from the Faker name lists")
    multiword = sum(len(v.split()) >= 2 or "," in v or "^" in v for v in cleaned) / len(cleaned)
    if multiword < 0.5:
        return Judgment(REVIEW, "mostly single-token values in a name column")
    return Judgment(REAL, "column of distinct, real-looking person names")


# ---------------------------------------------------------------------------
# Dates of birth and MRNs
# ---------------------------------------------------------------------------

DATE = re.compile(r"^(?:(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})|(\d{1,2})[-/.](\d{1,2})[-/.](\d{4}))(?:[ T].*)?$")


def parse_date(value: str) -> date | None:
    match = DATE.match(value.strip())
    if not match:
        return None
    try:
        if match[1]:
            return date(int(match[1]), int(match[2]), int(match[3]))
        return date(int(match[6]), int(match[4]), int(match[5]))
    except ValueError:
        return None


def judge_dob(value: str, today: date | None = None) -> Judgment:
    today = today or date.today()
    parsed = parse_date(value)
    if parsed is None:
        return Judgment(NOT_SENSITIVE, "not a date")
    if parsed > today:
        return Judgment(PLACEHOLDER, "future date")
    if parsed in {date(1900, 1, 1), date(1970, 1, 1), date(1901, 1, 1), date(2000, 1, 1), date(1111, 11, 11)} or parsed.year < 1900:
        return Judgment(PLACEHOLDER, "default or epoch date")
    return Judgment(REAL, "plausible date of birth")


def judge_dob_column(values: list[str], today: date | None = None) -> Judgment:
    cleaned = [v.strip() for v in values if v and v.strip()]
    if not cleaned:
        return Judgment(NOT_SENSITIVE, "empty column")
    verdicts = [judge_dob(v, today).verdict for v in cleaned]
    if verdicts.count(REAL) == 0:
        return Judgment(PLACEHOLDER, "only placeholder dates")
    if len(cleaned) >= 5 and len(set(cleaned)) == 1:
        return Judgment(PLACEHOLDER, "the same date repeated across rows")
    return Judgment(REAL, "plausible dates of birth")


def judge_mrn(value: str) -> Judgment:
    text = value.strip()
    folded = text.casefold()
    digits = re.sub(r"\D", "", text)
    if re.search(r"(?i)test|fake|sample|dummy|example|placeholder|demo|xxx", folded):
        return Judgment(PLACEHOLDER, "test marker in identifier")
    if len(digits) < 5:
        return Judgment(PLACEHOLDER, "fewer than 5 digits")
    if len(set(digits)) == 1 or sequential(digits) or digits in {"123456", "1234567", "12345678"}:
        return Judgment(PLACEHOLDER, "repeated or sequential digits")
    return Judgment(REAL, "plausible medical record number")


# ---------------------------------------------------------------------------
# Health information
# ---------------------------------------------------------------------------

ICD10 = re.compile(r"\b([A-TV-Z][0-9][0-9AB](?:\.[0-9A-TV-Z]{1,4})?)\b")
ICD10_CHAPTER_OK = re.compile(r"^(?:[A-B]\d{2}|C\d{2}|D[0-8]\d|E\d{2}|F\d{2}|G\d{2}|H\d{2}|I\d{2}|J\d{2}|K\d{2}|L\d{2}|"
                              r"M\d{2}|N\d{2}|O\d{2}|P\d{2}|Q\d{2}|R\d{2}|S\d{2}|T\d{2}|V\d{2}|W\d{2}|X\d{2}|Y\d{2}|Z\d{2})")
NDC = re.compile(r"\b(\d{4,5}-\d{3,4}-\d{1,2})\b")


def icd10(value: str) -> bool:
    match = ICD10.fullmatch(value.strip().upper())
    return bool(match and ICD10_CHAPTER_OK.match(match[1]))
