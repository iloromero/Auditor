"""Deterministic rules (v2).

Findings are grouped: one finding per file (or archive member), rule and column, with occurrence counts,
distinct values, a verdict breakdown and masked examples. Raw values never leave the worker in a finding.
Groups that need judgment carry a ``context`` block (raw values and nearby lines) that the coordinator holds in
memory for local model review and never writes to disk.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import stat
import time
from collections import Counter
from pathlib import PurePosixPath

import re2

from . import placeholder as ph
from .placeholder import NOT_SENSITIVE, PLACEHOLDER, REAL, REVIEW, Judgment
from .roles import (CONFIG, DATA, DOCUMENT, GENERATED, LOG, NOTEBOOK_CODE, NOTEBOOK_OUTPUT, PROSE, SOURCE,
                    base_role, content_role)
from .sql_rows import PATIENT_TABLE, SQLRow, sql_rows

VERSION = "2.0"
CATEGORIES = ("Security", "PHI", "PII", "Secrets")
SEVERITIES = ("critical", "high", "medium", "low")
CONFIDENCE_LEVELS = ("low", "medium", "high")
REMEDIATION = {
    "PHI": "Restrict access and move the export to an approved health-data store.",
    "PII": "Restrict access and remove unnecessary copies under the applicable retention policy.",
    "Secrets": "Revoke and rotate affected credentials. Remove copies and review access logs.",
    "Security": "Verify exposure on the original system and restrict access to the affected resource.",
}
UNSAFE_DISPLAY = re.compile(r"[\x00-\x1f\x7f]")
INTERNAL_MEMBER = re.compile(r"^(?:Page |Table |MIME part |Git object |Entry )\d+$|^Notebook (?:code|outputs)$")
MAX_LINES = 20
MAX_REFS = 50
MAX_CONTEXT = 4000
HEALTH = re2.compile(r"(?i)\b(?:mrn|encounter|icd[ _-]?10|cpt|ndc|loinc|diagnos\w*|medication|payer|member[ _-]?id|patient|clinicaldocument|diagnosticreport)\b")
SENSITIVE_HEADER = re2.compile(r"(?i)^(?:ssn|social[_ -]security|(?:patient[_ -]?)?name|first[_ -]name|last[_ -]name|"
                               r"mrn|medical[_ -]record|dob|birth(?:date|[_ -]date)|address|phone|email|"
                               r"member[_ -]id|encounter[_ -]id|passport|driver[_ -]license|diagnosis|medication)$")
FIELD = re2.compile(
    r"(?im)(?:^|[\s,{])[\"']?"
    r"(patient[ _-]?name|mrn|encounter[ _-]?id|member[ _-]?id|dob|birthdate|birth[ _-]?date|"
    r"date[ _-]?of[ _-]?birth|name|first[ _-]?name|last[ _-]?name|address|phone|passport|"
    r"driver[ _-]?licen[cs]e|medical[ _-]?record|medicare[ _-]?id|patient[ _-]?id)"
    r"[\"']?\s*[:=]\s*[\"']?([^\r\n\"',;{}<>]{1,100})"
)
WEB_ROOT = {"www", "wwwroot", "public_html", "htdocs", "webroot", "public"}
PRIVATE_NAMES = {".htpasswd", "shadow", ".pgpass", ".netrc", ".git-credentials", "kubeconfig", "credentials",
                 "login data", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
DATABASE_SUFFIX = {".sqlite", ".sqlite3", ".db", ".duckdb", ".mdb", ".accdb", ".mdf", ".ldf", ".ndf", ".ibd", ".frm",
                   ".myd", ".myi", ".wt", ".rdb", ".dump"}
SERIALIZED_SUFFIX = {".pkl", ".pickle", ".joblib"}

# --- Patterns ---------------------------------------------------------------------------------------------
SSN_PATTERN = re2.compile(r"(?:^|[^0-9-])([0-9]{3}-[0-9]{2}-[0-9]{4})(?:[^0-9-]|$)")
SSN_BARE = re2.compile(r"(?i)\b(?:ssn|social security(?: number)?)\b\W{0,12}([0-9]{9})\b")
CARD_CANDIDATE = re2.compile(r"(?:^|[^0-9])([0-9](?:[ -]?[0-9]){12,18})(?:[^0-9]|$)")
IBAN = re2.compile(r"\b([A-Z]{2}[0-9]{2}[A-Z0-9]{11,30})\b")
IBAN_LABEL = re2.compile(r"(?i)\biban\b")
ROUTING = re2.compile(r"(?i)\b(?:aba|routing(?:[ _-]?(?:number|no))?)\b\W{0,8}([0-9]{9})\b")
MBI = re2.compile(r"\b([1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9][0-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9][0-9][AC-HJKMNP-RT-Y]{2}[0-9]{2})\b")
PRIVATE_KEY = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY-----(.*?)(?:-----END \1PRIVATE KEY-----|\Z)", re.S)
CONNECTION_URL = re2.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]{1,24}://[^\s:/@'\"`<>]*:[^\s@'\"`<>]{1,512}@[^\s/'\"`<>?#]+)")
JWT = re2.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,})\b")
TLS_OFF = [
    re2.compile(r"(?i)(?:\b|_)(?:ssl_?|tls_?|https_?|cert_?)?verify(?:_?ssl|_?tls|_?certs?|_?certificates?|_?peer|_?host(?:name)?|_?server)?['\"]?\s*(?::|=|:=|=>)\s*(?:False|false|FALSE|0|no|off|none|None)\b"),
    re2.compile(r"(?i)\brejectUnauthorized['\"]?\s*:\s*false\b"),
    re2.compile(r"(?i)\bCURLOPT_SSL_VERIFY(?:PEER|HOST)\b\s*[,=]\s*(?:0|false)\b"),
    re2.compile(r"(?i)\bInsecureSkipVerify\s*:\s*true\b"),
    re2.compile(r"(?i)\binsecure[_-]?skip[_-]?tls[_-]?verify['\"]?\s*[:=]\s*true\b"),
    re2.compile(r"(?i)\bNODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*[:=]\s*['\"]?0\b"),
    re2.compile(r"\bssl\._create_unverified_context\b|\bcheck_hostname\s*=\s*False\b|\bverify_mode\s*=\s*(?:ssl\.)?CERT_NONE\b"),
    re2.compile(r"(?i)\bsslmode\s*=\s*disable\b"),
]
DISABLE_WARNINGS = re2.compile(r"urllib3\.disable_warnings|requests\.packages\.urllib3\.disable_warnings")
INSECURE_WARNING = re2.compile(r"InsecureRequestWarning")
DEBUG_ON = re2.compile(r"(?i)^\s*(?:export\s+)?['\"]?(?:debug|flask_debug|django_debug|app_debug|debug_mode|display_errors)['\"]?\s*[:=]\s*['\"]?(?:true|1|yes|on)['\"]?\s*(?:[#;,].*)?$")
WEB_SHELL = re2.compile(r"(?i)\beval\s*\(\s*(?:base64_decode|gzinflate|str_rot13)\s*\(")
CONNECTION_HOST = re2.compile(r"(?i)(?:(?:^|[\s;\"'])(?:data source|server|address|addr|network address|host|hostname)\s*=\s*([^;\"'<>\s][^;\"'<>]{0,120})"
                              r"|jdbc:[a-z0-9]+:(?:thin:@)?//([^/:;\"'<>\s]+)|\bDRIVER=\{[^}]*\};\s*SERVER=([^;\"'<>]+))")
HOME_PATH = re2.compile(r"(?i)(?:[A-Z]:\\\\?Users\\\\?|/Users/|/home/)([A-Za-z0-9._@-]{2,64})")
INTERNAL_DOMAIN = re2.compile(r"(?i)\.(?:local|corp|internal|intra|intranet|lan|ad|domain|private|priv|org\.local)$")
PRIVATE_IP = re2.compile(r"^(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)$")
PG_HBA_LINE = re.compile(r"^\s*(local|host|hostssl|hostnossl|hostgssenc|hostnogssenc)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?(?:\s+(\S+))?")
NGINX_AUTOINDEX = re2.compile(r"(?i)^\s*autoindex\s+on\s*;")
NGINX_TOKENS = re2.compile(r"(?i)^\s*server_tokens\s+(?:on|build)\s*;")
NGINX_LISTEN80 = re2.compile(r"(?i)^\s*listen\s+(?:\[::\]:|0\.0\.0\.0:)?80(?:\s|;)")
NGINX_REDIRECT = re2.compile(r"(?i)\breturn\s+30[18]\s+https|\brewrite\s+\S+\s+https://")
APACHE_INDEXES = re2.compile(r"(?i)^\s*Options\s+(?:[^#\n]*\s)?\+?Indexes\b")
APACHE_TOKENS = re2.compile(r"(?i)^\s*(?:ServerTokens\s+(?:Full|OS)|ServerSignature\s+On)\b")
SUDO_NOPASSWD = re2.compile(r"(?i)^\s*[^#\s].*\bNOPASSWD\s*:\s*ALL\b")
CRON_LINE = re2.compile(r"^\s*(?:@(?:reboot|daily|hourly|weekly|monthly|yearly)|[0-9*/,-]+\s+[0-9*/,-]+\s+[0-9*/,-]+\s+[0-9*/,-]+\s+[0-9*/,-]+)\s+\S")
NAME_LABEL = re2.compile(r"(?i)\b(?:patient(?: name)?|name|full name|first name|last name|member|insured|subscriber)\s*[:=]\s*([A-Z][A-Za-z'\-]+(?:,? [A-Z][A-Za-z'\-.]+){1,3})")
DOB_LABEL = re2.compile(r"(?i)\b(?:dob|d\.o\.b\.?|date of birth|birth ?date|born)\s*[:=]?\s*((?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2})|(?:\d{1,2}[-/.]\d{1,2}[-/.]\d{4}))")
MRN_LABEL = re2.compile(r"(?i)\b(?:mrn|medical record(?: number| no\.?)?|patient id|chart(?: number| no\.?))\s*[:#=]?\s*([A-Z0-9-]{4,20})\b")
HEALTH_LABEL = re2.compile(r"(?i)\b(?:diagnos(?:is|ed|es)|dx|icd[- ]?10(?:-cm)?|medications?|prescribed|rx|procedure|cpt|ndc|loinc|"
                           r"admitted|discharged?|encounter|chief complaint|lab results?|allerg(?:y|ies))\b\s*[:#=-]?\s*(\S.{0,80})?")
COPYRIGHT = re2.compile(r"(?i)copyright|\(c\)|@license|licensed under|@author|author:|maintainer")
ICD_IN_TEXT = re2.compile(r"\b([A-TV-Z][0-9][0-9AB]\.[0-9A-TV-Z]{1,4})\b")
# Narrative clinical notes name the patient without a "Name:" label: "this patient, Robert A Smith,",
# "Mrs. Jane Roe", "Certification of Terminal Illness for Robert A Smith". Only cued full names count.
NARRATIVE_NAME = re2.compile(
    r"(?:\b(?:[Tt]his|[Tt]he|[Oo]ur|[Ss]aid) (?:patient|resident|beneficiary|decedent|client),?\s+"
    r"|\b(?:Mr|Mrs|Ms|Miss)\.?\s+"
    r"|(?i:\b(?:certification|recertification|discharge summary|progress note|history and physical|consult(?:ation)? note|"
    r"plan of care|face[- ]to[- ]face)\b[^.\n<>]{0,40}?\bfor)\s+)"
    r"([A-Z][a-z][A-Za-z'\-]+(?: (?:[A-Z][a-z][A-Za-z'\-]+|[A-Z]\.|[A-Z]\b)){1,3})")
NARRATIVE_STOP = frozenset((
    "benefit period hospice medical director patient patients person care plan the this date start end review note notes "
    "summary team services service program physician provider certification terminal illness report health home center "
    "hospital clinic department unit system data medicine nurse nursing practitioner admission discharge period initial "
    "record records services jr sr md do np rn pa phd").split())
CLINICAL_NARRATIVE = re2.compile(r"(?i)\b(?:diagnos(?:is|ed|es)|prognosis|hospice|terminal(?:ly)? ill|palliative|admitted|"
                                 r"discharged|comorbid\w*|presents? with|chief complaint|life expectancy|"
                                 r"history of (?:present illness|[a-z]+ (?:disease|cancer|failure)))\b")
COLUMN_TYPES = [
    ("ssn", re.compile(r"^(?:ssn|ss_?n(?:um|o|umber)?|social_?security(?:_?(?:number|no|num))?|soc_?sec(?:_?(?:no|num|number))?|taxpayer_?id)$")),
    ("person-name", re.compile(r"^(?:(?:patient|member|person|employee|customer|client|guarantor|subscriber|insured|guardian|mother|father|contact|emergency_?contact|next_?of_?kin|resident|student)_?)?"
                               r"(?:full_?|first_?|last_?|given_?|family_?|middle_?|sur|legal_?)?name(?:_?(?:first|last|full|given|family))?$|^(?:fname|lname|firstname|lastname|surname|givenname|familyname|forename)$")),
    ("date-of-birth", re.compile(r"^(?:dob|d_o_b|date_?of_?birth|birth_?(?:date|dt|day)|birthdate|birthday|bdate|patient_?dob)$")),
    ("mrn", re.compile(r"^(?:mrn|patient_?mrn|medical_?record(?:_?(?:number|no|num|id))?|chart_?(?:number|no|num)|med_?rec_?(?:no|num|number))$")),
    ("member-id", re.compile(r"^(?:patient_?(?:identifier|number|no)|member_?(?:id|number|no)|subscriber_?(?:id|number)|beneficiary_?id|insurance_?(?:id|number|no)|policy_?(?:number|no)|medicare_?(?:id|number)|medicaid_?(?:id|number)|mbi)$")),
    ("email-address", re.compile(r"^(?:e_?mail(?:_?address)?|email_?addr|contact_?email|personal_?email|work_?email|patient_?email)$")),
    ("phone-number", re.compile(r"^(?:phone(?:_?(?:number|no|num))?|telephone(?:_?number)?|tel|mobile(?:_?phone)?|cell(?:_?phone)?|home_?phone|work_?phone|contact_?(?:phone|number)|patient_?phone)$")),
    ("postal-address", re.compile(r"^(?:(?:street_?|home_?|mailing_?|postal_?|residential_?|patient_?)?address(?:_?(?:line_?)?[12])?|addr[12]?|street(?:_?address)?)$")),
    ("payment-card", re.compile(r"^(?:(?:credit_?|debit_?)?card_?(?:number|no|num)|cc_?(?:number|num|no)?|ccn|pan|credit_?card(?:_?number)?)$")),
    ("drivers-license", re.compile(r"^(?:drivers?_?licen[cs]e(?:_?(?:number|no))?|dl_?(?:number|no))$")),
    ("passport", re.compile(r"^passport(?:_?(?:number|no))?$")),
]
CARE_ACCOUNT = re.compile(r"(?:hospital|hosp|patient|pat)_?(?:account|acct)(?:_?(?:id|identifier|no|num|number|nbr))?")
HEALTH_COLUMN = re.compile(r"(?:^|_)(?:diagnos\w*|dx\d*|icd\w*|condition(?:s|_name|_code)?|problem(?:s|_list)?|medication\w*|meds|drug(?:s|_name)?|rx|ndc|prescription\w*|procedure\w*|cpt\w*|hcpcs|loinc|"
                           r"lab_?results?|test_?results?|allerg\w*|encounter\w*|admission\w*|admit_?\w*|discharge\w*|visit_?(?:reason|type|date)|chief_?complaint|clinical_?notes?|treatment\w*|symptoms?|disease\w*|vaccin\w*|immuniz\w*)(?:_|$)")
IDENTIFIER_COLUMNS = {"ssn", "person-name", "date-of-birth", "mrn", "member-id", "email-address", "phone-number",
                      "postal-address", "payment-card", "drivers-license", "passport"}
STRONG_IDENTIFIERS = {"ssn", "date-of-birth", "mrn", "member-id", "payment-card", "drivers-license", "passport"}
TITLES = {
    "ssn": "Social Security numbers", "person-name": "Person names", "date-of-birth": "Dates of birth",
    "mrn": "Medical record numbers", "member-id": "Member or patient identifiers", "email-address": "Email addresses",
    "phone-number": "Telephone numbers", "postal-address": "Postal addresses", "payment-card": "Payment card numbers",
    "drivers-license": "Driver's license numbers", "passport": "Passport numbers",
}


def opaque(key: bytes, *parts: str) -> str:
    message = "\0".join(parts).encode("utf-8", errors="surrogateescape")
    return hmac.new(key, message, hashlib.sha256).hexdigest()[:24]


def masked_path(name: str) -> str:
    """v2 shows real relative paths; only control characters are replaced."""
    return UNSAFE_DISPLAY.sub("\ufffd", name.encode("utf-8", "replace").decode("utf-8"))[:2000]


def file_member(member: str, kind: str) -> str:
    parts = member.split(" / ")
    while parts and INTERNAL_MEMBER.fullmatch(parts[-1]):
        parts.pop()
    if parts and kind in {"Office XML", "Spreadsheet"}:
        if parts[-1].startswith(("xl/", "word/", "ppt/", "docProps/", "_rels/")):
            parts.pop()
    return " / ".join(parts)


def mask(rule: str, value: str) -> str:
    value = " ".join(str(value).split())
    if not value:
        return ""
    digits = re.sub(r"\D", "", value)
    if rule in {"ssn"}:
        return "***-**-" + digits[-4:] if len(digits) >= 4 else "***"
    if rule in {"payment-card"}:
        return "**** **** **** " + digits[-4:]
    if rule in {"phone-number"}:
        return "***-***-" + digits[-4:]
    if rule in {"email-address", "employee-identifier"}:
        local, _, domain = value.partition("@")
        return (local[:1] + "***@" + domain) if domain else value[:1] + "***"
    if rule in {"date-of-birth"}:
        return value[:2] + "**-**-**" if len(value) >= 4 else "****"
    if rule in {"person-name", "phi-record", "pii-record", "healthcare-record"}:
        return " ".join(part[:1] + "***" for part in value.replace(",", " ").split()[:3])
    if rule in {"internal-hostname", "pg-hba-open", "tls-verification-disabled", "debug-enabled",
                "insecure-request-warning", "notebook-output-exposure"}:
        return value[:120]
    if rule == "default-credential-documented":
        return value[:2] + "*" * max(1, len(value) - 2)
    if len(value) <= 6:
        return value[:1] + "*" * (len(value) - 1)
    keep = 4 if ph.vendor_key(value) else 2
    return value[:keep] + "*" * min(12, len(value) - keep * 2) + value[-2:]


class Observations:
    """Collect grouped findings for one extracted part of one input."""

    def __init__(self, key: bytes, name: str, member: str, kind: str, records: int = 0,
                 *, builtin_confidence: str = "low", role: str | None = None, allowlist: dict | None = None,
                 text_hint: str = "", custom=None):
        self.key = key
        self.name = name
        self.member = member
        self.kind = kind
        self.records = records
        self.file_id = opaque(key, "file", name)
        logical_member = file_member(member, kind)
        self.logical_member = logical_member
        self.archive_file_ref = opaque(key, "member-file", name, logical_member) if logical_member else None
        self.path = masked_path(name)
        self.location = member.rsplit(" / ", 1)[-1] if logical_member else name
        self.role = role or content_role(name, member, kind, text_hint, records)
        self.allowlist = allowlist or {}
        self.custom = custom
        self.builtin_confidences = CONFIDENCE_LEVELS[CONFIDENCE_LEVELS.index(builtin_confidence):]
        self.groups: dict[str, dict] = {}
        self.raw: dict[str, dict] = {}
        self.line_values: dict[tuple[int, str], str] = {}
        self.lines: list[str] = []
        self.omitted = 0
        self._final: list[dict] | None = None

    # -- group bookkeeping ------------------------------------------------------------------------------
    @property
    def ids(self):
        return set(self.groups)

    @property
    def findings(self) -> list[dict]:
        if self._final is None:
            self._final = [self.finalize_group(group) for group in self.groups.values()]
        return self._final

    def group_id(self, rule: str, column: str | None, category: str = "", variant: str = "") -> str:
        parts = (self.name, self.logical_member, rule, column or "", category) + ((variant,) if variant else ())
        return opaque(self.key, "group", *parts)

    def ensure(self, category: str, rule: str, *, column: str | None = None, severity: str = "high",
               rationale: str = "", source: str = "Auditor", confidence: str = "high", variant: str = "") -> dict:
        identity = self.group_id(rule, column, category if rule.startswith("model-") else "", variant)
        group = self.groups.get(identity)
        if group is None:
            self._final = None
            group = {
                "id": identity, "evidence_ids": [identity], "file_id": self.file_id, "path": self.path,
                "member": masked_path(self.member) if self.member else None, "archive_file_ref": self.archive_file_ref,
                "line": None, "lines": [], "column": column, "category": category, "severity": severity,
                "confidence": confidence, "rule": rule, "source": source, "sources": [source], "rule_version": VERSION,
                "rationale": rationale, "remediation": REMEDIATION[category], "evidence": f"<{rule}>",
                "reference": None, "value_refs": [], "examples": [], "role": self.role,
                "counts": {"occurrences": 0, "distinct": 0, REAL: 0, REVIEW: 0, PLACEHOLDER: 0, NOT_SENSITIVE: 0, "rows": 0},
                "verdict": NOT_SENSITIVE, "verdict_reason": "", "verdict_source": "rules", "rule_verdict": NOT_SENSITIVE,
                "reasons": {}, "validators": [], "kind": self.kind, "records": self.records,
                "approximate": self.kind in {"Database strings"}, "likely_test": False,
            }
            self.groups[identity] = group
            self.raw[identity] = {"values": [], "seen": set(), "examples": [], "lines": [], "first_review_line": None}
        else:
            if source not in group["sources"]:
                group["sources"].append(source)
            if category == "PHI" and group["category"] == "PII":
                group["category"] = "PHI"
                group["remediation"] = REMEDIATION["PHI"]
        return group

    def record(self, category: str, rule: str, judgment: Judgment, value: str = "", line: int | None = None, *,
               column: str | None = None, severity: str = "high", rationale: str = "", source: str = "Auditor",
               confidence: str = "high", display: str | None = None, variant: str = "") -> dict | None:
        if source == "Auditor" and confidence not in self.builtin_confidences and judgment.verdict != REAL:
            return None
        self._final = None
        group = self.ensure(category, rule, column=column, severity=severity, rationale=rationale, source=source,
                            confidence=confidence, variant=variant)
        raw = self.raw[group["id"]]
        counts = group["counts"]
        counts["occurrences"] += 1
        counts[judgment.verdict] += 1
        if judgment.verdict in {PLACEHOLDER, NOT_SENSITIVE} or judgment.verdict != REAL:
            group["reasons"][judgment.reason] = group["reasons"].get(judgment.reason, 0) + 1
        if judgment.validator and judgment.validator not in group["validators"] and len(group["validators"]) < 6:
            group["validators"].append(judgment.validator)
        if ph.STRENGTH[judgment.verdict] > ph.STRENGTH[group["rule_verdict"]]:
            group["rule_verdict"] = judgment.verdict
            group["verdict_reason"] = judgment.reason
        elif not group["verdict_reason"]:
            group["verdict_reason"] = judgment.reason
        if line is not None:
            if group["line"] is None:
                group["line"] = line
            if len(group["lines"]) < MAX_LINES and line not in group["lines"]:
                group["lines"].append(line)
            if judgment.verdict == REVIEW and raw["first_review_line"] is None:
                raw["first_review_line"] = line
        if value:
            folded = value.strip().casefold()
            fingerprint = hash(folded)
            if fingerprint not in raw["seen"]:
                if len(raw["seen"]) < 200_000:
                    raw["seen"].add(fingerprint)
                counts["distinct"] += 1
                reference = opaque(self.key, "value", folded)
                if group["reference"] is None:
                    group["reference"] = reference
                if len(group["value_refs"]) < MAX_REFS:
                    group["value_refs"].append(reference)
                if len(raw["values"]) < 20:
                    raw["values"].append((value[:500], judgment.verdict, line))
                shown = display if display is not None else mask(rule, value)
                if shown and len(group["examples"]) < 3 and judgment.verdict in {REAL, REVIEW}:
                    group["examples"].append(shown)
                elif shown and len(raw["examples"]) < 3:
                    raw["examples"].append(shown)
            if line is not None:
                self.line_values[(line, folded)] = group["id"]
        elif display and len(group["examples"]) < 3 and display not in group["examples"]:
            group["examples"].append(display[:160])
        return group

    def add_aggregate(self, category: str, rule: str, verdict: str, reason: str, *, column: str | None,
                      counts: dict, examples: list[str], refs: list[str], lines: list[int], severity: str,
                      rationale: str, samples: list[tuple[str, str]] | None = None, validators=(),
                      reasons: dict | None = None, source: str = "Auditor") -> dict:
        self._final = None
        group = self.ensure(category, rule, column=column, severity=severity, rationale=rationale, source=source)
        group["counts"].update(counts)
        group["examples"] = examples[:3]
        group["value_refs"] = refs[:MAX_REFS]
        group["reference"] = refs[0] if refs else None
        group["lines"] = lines[:MAX_LINES]
        group["line"] = lines[0] if lines else None
        group["rule_verdict"] = verdict
        group["verdict_reason"] = reason
        group["reasons"] = dict(reasons or {})
        group["validators"] = list(validators)[:6]
        self.raw[group["id"]]["values"] = [(value, verdict_, None) for value, verdict_ in (samples or [])][:20]
        return group

    def finalize_group(self, group: dict) -> dict:
        verdict = group["rule_verdict"]
        group["verdict"] = verdict
        group["likely_test"] = verdict in {PLACEHOLDER, NOT_SENSITIVE}
        counts = group["counts"]
        if group["category"] in {"PHI", "PII"} and verdict == REAL:
            real_records = counts.get("rows") or counts.get(REAL, 0)
            if real_records >= 1000 and group["severity"] in {"high", "critical"}:
                group["severity"] = "critical"
        group["base_severity"] = group["severity"]
        if verdict in {PLACEHOLDER, NOT_SENSITIVE}:
            group["severity"] = "low"
            if group["reasons"]:
                group["verdict_reason"] = max(group["reasons"].items(), key=lambda item: item[1])[0]
        validator = "; ".join(group["validators"]) or group["verdict_reason"] or "observed"
        group["evidence"] = f"<{group['rule']}; {validator}>"
        return group

    def contexts(self) -> dict[str, dict]:
        """Raw context for groups that need model judgment. Held in coordinator memory only."""
        from .judge import needs_context

        output = {}
        for group in self.findings:
            if not needs_context(group):
                continue
            raw = self.raw.get(group["id"], {})
            wanted = {REVIEW, REAL} if group["verdict"] in {REVIEW, REAL} else {PLACEHOLDER, NOT_SENSITIVE}
            values = [value for value, verdict, _ in raw.get("values", []) if verdict in wanted][:10]
            if not values:
                values = [value for value, _, _ in raw.get("values", [])][:10]
            line = raw.get("first_review_line") or next((ln for _, verdict, ln in raw.get("values", []) if verdict in wanted and ln), None) or group["line"]
            excerpt = ""
            if line and self.lines:
                start = max(0, line - 6)
                excerpt = "\n".join(f"{start + index + 1}: {text[:300]}"
                                    for index, text in enumerate(self.lines[start:line + 5]))
            output[group["id"]] = {"values": values, "excerpt": excerpt[:MAX_CONTEXT],
                                   "column": group["column"], "role": self.role, "kind": self.kind}
        return output

    # -- file metadata --------------------------------------------------------------------------------
    def add(self, category: str, rule: str, rationale: str, value: str = "", line: int | None = None,
            severity: str = "high", confidence: str = "high", test: bool = False,
            source: str = "Auditor", validator: str | None = None, column: str | None = None) -> None:
        """Compatibility entry point for file-level and external-rule findings."""
        judgment = Judgment(PLACEHOLDER if test else REAL, "rule marked as test data" if test else rationale, validator or "")
        self.record(category, rule, judgment, value, line, column=column, severity=severity, rationale=rationale,
                    source=source, confidence=confidence)

    def metadata(self, mode: int, size: int, inspected: bool, mtime: int = 0) -> None:
        name = (self.member or self.name).lower()
        location = PurePosixPath(name)
        if not self.member and size and location.name in PRIVATE_NAMES:
            self.record("Secrets", "credential-file", Judgment(REVIEW, "file type commonly used to store credentials"),
                        line=None, severity="high", rationale="The file name identifies a credential store. Verify whether it holds live credentials.",
                        display=location.name)
        if not self.member and size and location.suffix in {".pfx", ".p12", ".jks", ".kdbx", ".keystore"}:
            self.record("Secrets", "credential-file", Judgment(REVIEW, "keystore or password database"), severity="high",
                        rationale="A keystore or password database is present.", display=location.suffix)
        if not self.member and location.name == "authorized_keys" and size:
            self.record("Security", "authorized-keys", Judgment(REAL, "SSH authorized_keys file"), severity="low",
                        rationale="An SSH authorized_keys file grants key-based logins on the original server.",
                        display="authorized_keys")
        generated = base_role(self.name) == GENERATED
        if WEB_ROOT.intersection(location.parts[:-1]) and not generated:
            if ".git" in location.parts:
                self.record("Security", "web-git", Judgment(REAL, "repository metadata under a web root"), severity="medium",
                            rationale="Repository metadata is located under a likely web root.")
            if (location.suffix in {".sql", ".bak", ".zip", ".tar", ".tgz", ".gz", ".dump", ".old", ".sqlite", ".db", ".backup"}
                    or location.name == ".env" or location.name.startswith(".env.")):
                self.record("Security", "web-backup", Judgment(REAL, "backup, dump or environment file under a web root"),
                            severity="high", rationale="A backup, dump or environment file lies under a likely web root.",
                            display=location.name)
        if ("uploads" in location.parts and location.suffix in {".php", ".jsp", ".aspx", ".cgi"}
                and 0 < time.time_ns() - mtime < 30 * 86400 * 10**9):
            self.record("Security", "recent-upload-script", Judgment(REVIEW, "recently modified script in an upload directory"),
                        severity="low", rationale="An executable script in an upload directory was recently modified.",
                        confidence="low")
        if not self.member and size and location.suffix in DATABASE_SUFFIX and not generated:
            self.record("Security", "database-file", Judgment(REAL, "database file"), severity="low",
                        rationale="A database file is present. Its contents were inspected separately.",
                        display=location.suffix)
        if not self.member and size and location.suffix in SERIALIZED_SUFFIX and not generated:
            self.record("Security", "unsafe-serialized-object", Judgment(REAL, "serialized Python object"), severity="low",
                        rationale="Pickle and joblib files execute code when loaded and can hold copies of internal data. Auditor extracted strings without loading it.",
                        display=location.suffix)
        if not self.member and mode & stat.S_IROTH and any(
                item["category"] in {"Secrets", "PII", "PHI"} and item["rule_verdict"] == REAL for item in self.groups.values()):
            self.record("Security", "world-readable", Judgment(REAL, "world-readable file with sensitive content"),
                        severity="medium", rationale="The copied tree marks a file with sensitive evidence as world-readable.")

    # -- text -------------------------------------------------------------------------------------------
    ner = None  # Optional person-name recognizer for document paragraphs, set by the worker.

    def text(self, text: str, health_format: bool = False, *, tabular: bool = False) -> None:
        text = text or ""
        self.lines = text.splitlines()
        role = self.role
        if self.kind == "SQL dump":
            for offset, line in enumerate(self.lines, 1):
                self.secret_line(line, offset)
                self.custom_line(line, offset)
            self.sql_text(text)
            return
        self.private_keys(text)
        if role == GENERATED:
            for offset, line in enumerate(self.lines, 1):
                if len(line) <= 200_000:
                    self.vendor_keys(line, offset)
                    self.custom_line(line, offset)
            return
        self.special_files(text)
        disable_warnings = bool(DISABLE_WARNINGS.search(text))
        personal = role in {DATA, DOCUMENT, LOG, NOTEBOOK_OUTPUT} and not tabular
        long_line = 1000 if role in {LOG, NOTEBOOK_OUTPUT} else 20_000
        for offset, line in enumerate(self.lines, 1):
            if len(line) > 20_000:
                line = line[:20_000]
            self.secret_line(line, offset)
            self.security_line(line, offset, disable_warnings)
            self.custom_line(line, offset)
            if personal and len(line) <= long_line:
                self.personal_line(line, offset)
        if personal and role in {DOCUMENT, DATA, LOG, NOTEBOOK_OUTPUT}:
            self.records_in_text(text)
        elif role in {SOURCE, PROSE, CONFIG, NOTEBOOK_CODE} and not tabular:
            self.narrative_phi(text)
        if health_format:
            self.healthcare_format(text)

    # -- operator custom patterns -------------------------------------------------------------------------
    def custom_line(self, line: str, offset: int | None) -> None:
        """Run the operator's custom patterns on one line or table cell. Applies to every file role."""
        if not self.custom:
            return
        from .custom_rules import RULE, mask as custom_mask

        for item, value in self.custom.find(line):
            group = self.record(
                item.category, RULE, Judgment(item.verdict, f"matches custom pattern {item.name}", "custom pattern"),
                value, offset, severity=item.severity, source="Custom pattern", variant=item.id,
                rationale=f"Matches the operator-defined custom pattern \u201c{item.name}\u201d.",
                display=custom_mask(item, value))
            if group is not None:
                group["custom_id"] = item.id
                group["title"] = item.name

    # -- secrets ----------------------------------------------------------------------------------------
    def private_keys(self, text: str) -> None:
        if "PRIVATE KEY-----" not in text:
            return
        for match in PRIVATE_KEY.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            body = match[0]
            if ph.private_key_has_body(body):
                judgment = Judgment(PLACEHOLDER, "private key in a test or example file", "key body present") if (
                    ph.test_path(self.location) and re.search(r"(?i)test|example|fixture|dummy", self.location)) else Judgment(
                    REAL, "private key with a body", "key body present")
            else:
                judgment = Judgment(PLACEHOLDER, "empty private-key template", "no key body")
            self.record("Secrets", "private-key", judgment, body[:200], line, severity="critical",
                        rationale="A private key block was found.", display=f"-----BEGIN {match[1]}PRIVATE KEY----- …")

    def vendor_keys(self, line: str, offset: int) -> list[str]:
        found = []
        for kind, pattern in ph.VENDOR_KEYS:
            for match in pattern.finditer(line):
                token = match[1]
                vendor = ph.vendor_key(token)
                if not vendor:
                    continue
                judgment = Judgment(PLACEHOLDER, "vendor's published example key", kind) if vendor[1] else Judgment(
                    REAL, "vendor-format key", kind)
                self.record("Secrets", "vendor-key", judgment, token, offset, severity="critical",
                            rationale="A credential in a recognized vendor key format was found.")
                found.append(token)
                if kind == "aws-access-key" and not vendor[1]:
                    self.aws_secret(line, offset)
        return found

    def aws_secret(self, line: str, offset: int) -> None:
        for match in ph.AWS_SECRET.finditer(line):
            candidate = match[1]
            if ph.char_classes(candidate) >= 3 and ph.entropy(candidate) > 4.0 and candidate not in ph.VENDOR_EXAMPLES:
                self.record("Secrets", "vendor-key", Judgment(REAL, "AWS secret access key next to an access key ID", "aws-secret-key"),
                            candidate, offset, severity="critical", rationale="A credential in a recognized vendor key format was found.")

    def secret_line(self, line: str, offset: int) -> None:
        role = self.role
        stripped = line.strip()
        if not stripped:
            return
        vendor_tokens = set(self.vendor_keys(line, offset))
        literal_context = role not in {SOURCE, NOTEBOOK_CODE} or not ph.COMMENT.match(line)
        for assignment in ph.assignments(line, role):
            value = assignment.value
            if value in vendor_tokens or any(token in value for token in vendor_tokens):
                continue
            judgment = ph.judge_secret(value, assignment.key, self.location, role=role)
            if judgment.verdict == NOT_SENSITIVE and judgment.reason == "template or environment reference":
                continue
            default = ph.KNOWN_DEFAULTS.get(value.strip().casefold())
            if default and (ph.example_file(self.location) or role == CONFIG):
                self.record("Security", "default-credential-documented",
                            Judgment(REAL, default, "known default"), value, offset, severity="low",
                            rationale="A well-known default credential is documented. It is risky only if deployed unchanged.")
                continue
            if ph.example_file(self.location) and judgment.verdict == REAL and not ph.vendor_key(value):
                judgment = Judgment(REVIEW, "real-looking value in an example or template file")
            self.record("Secrets", "credential-assignment", judgment, value, offset, severity="high",
                        rationale=f"A literal value is assigned to the credential field {assignment.key[:60]}.")
        if "://" in line and "@" in line and literal_context:
            for match in CONNECTION_URL.finditer(line):
                url = match[1]
                prefix = line[:match.start(1)]
                assembled = bool(re.search(r"(?:\bf|\bF)[\"']$|\$\{|\{[A-Za-z_]", prefix[-3:] + url)) or (
                    role in {SOURCE, NOTEBOOK_CODE} and not re.search(r"[\"'`]\s*$", prefix))
                judgment = ph.judge_connection_url(url, self.location, assembled=assembled)
                if judgment.verdict == NOT_SENSITIVE:
                    continue
                parts = ph.URL_PARTS.match(url)
                secret = parts["password"] if parts else url
                self.record("Secrets", "credential-url", judgment, secret, offset, severity="high",
                            rationale="A connection URL embeds a credential.",
                            display=(parts["scheme"] + "://" + parts["user"][:2] + "***:***@" + parts["host"]) if parts else None)
        if role in {CONFIG, LOG, NOTEBOOK_OUTPUT} and "eyJ" in line:
            for match in JWT.finditer(line):
                self.record("Secrets", "jwt", Judgment(REVIEW, "bearer token; may be expired"), match[1], offset,
                            severity="high", rationale="A JSON Web Token was found. Tokens grant access until they expire.")

    def external_secret(self, engine: str, rule_id: str, value: str, line: int) -> None:
        """Merge or judge a hit from Gitleaks or detect-secrets."""
        role = self.role
        folded = value.strip().casefold()
        existing = self.line_values.get((line, folded))
        if existing and existing in self.groups:
            group = self.groups[existing]
            if engine not in group["sources"]:
                group["sources"].append(engine)
            return
        vendor = ph.vendor_key(value)
        if vendor:
            judgment = Judgment(PLACEHOLDER, "vendor's published example key", vendor[0]) if vendor[1] else Judgment(
                REAL, "vendor-format key", vendor[0])
            group = self.record("Secrets", "vendor-key", judgment, value, line, severity="critical", source=engine,
                                rationale="A credential in a recognized vendor key format was found.")
            return
        if role == GENERATED or rule_id in {"generic-api-key", "Base64HighEntropyString", "HexHighEntropyString",
                                            "KeywordDetector", "Secret Keyword"}:
            # Generic and entropy candidates only corroborate literal assignments found by Auditor's rules.
            return
        if role in {DATA, DOCUMENT, PROSE}:
            return
        text = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        if role in {SOURCE, NOTEBOOK_CODE}:
            index = text.find(value)
            if index < 0 or (text[index - 1:index] not in {"'", '"', "`"}):
                return
        judgment = ph.judge_secret(value, rule_id, self.location, role=role)
        if judgment.verdict == NOT_SENSITIVE:
            return
        if judgment.verdict == REAL:
            judgment = Judgment(REVIEW, f"{engine} pattern {rule_id}; not a known vendor format")
        self.record("Secrets", "secret-pattern", judgment, value, line, severity="high", source=engine,
                    rationale=f"{engine} matched the {rule_id} rule.")

    # -- security ---------------------------------------------------------------------------------------
    def security_line(self, line: str, offset: int, disable_warnings: bool) -> None:
        role = self.role
        code_like = role in {SOURCE, NOTEBOOK_CODE, CONFIG}
        if code_like and not ph.COMMENT.match(line):
            for pattern in TLS_OFF:
                match = pattern.search(line)
                if match and not re.search(r"==\s*(?:False|false|0)|is\s+False|!=", line):
                    test = ph.test_path(self.location)
                    judgment = Judgment(NOT_SENSITIVE if test else REAL, "TLS setting in test code" if test else
                                        "TLS certificate verification disabled", "urllib3 warnings also silenced" if disable_warnings else "")
                    self.record("Security", "tls-verification-disabled", judgment, match[0].strip(), offset, severity="medium",
                                rationale="Certificate verification is turned off, which allows interception of HTTPS traffic.",
                                display=line.strip()[:120])
                    break
        if role in {NOTEBOOK_OUTPUT, LOG} and INSECURE_WARNING.search(line):
            self.record("Security", "insecure-request-warning", Judgment(REAL, "unverified HTTPS request recorded in output"),
                        "InsecureRequestWarning", offset, severity="low",
                        rationale="Committed output shows HTTPS requests made without certificate verification. It corroborates disabled TLS checks.",
                        display="InsecureRequestWarning")
        if role == CONFIG and DEBUG_ON.search(line) and not ph.test_path(self.location) and not ph.example_file(self.location):
            name = self.location.lower()
            if not re.search(r"(?i)(?:^|[/._-])(?:dev|devel|development|local|test|ci)(?:[/._-]|$)", name):
                self.record("Security", "debug-enabled", Judgment(REAL, "debug mode enabled in configuration"), line.strip(),
                            offset, severity="medium", rationale="Debug mode is enabled in deployed configuration. Debug pages can expose code, settings and data.",
                            display=line.strip()[:120])
        if role == SOURCE and self.location.lower().endswith(".php") and WEB_SHELL.search(line):
            self.record("Security", "possible-web-shell", Judgment(REVIEW, "obfuscated eval pattern"), line=offset, severity="medium",
                        rationale="An obfuscated eval pattern often indicates a web shell.", confidence="low")
        if role in {CONFIG, NOTEBOOK_OUTPUT, LOG} or self.location.lower().endswith((".dtsx", ".config", ".params", ".conmgr")):
            for match in CONNECTION_HOST.finditer(line):
                host = (match[1] or match[2] or match[3] or "").strip().strip("'\"").split(",")[0].split("\\")[0].strip()
                if self.internal_host(host):
                    judgment = Judgment(REAL, "internal or production server named in a connection string")
                    self.record("Security", "internal-hostname", judgment, host, offset, severity="low",
                                rationale="A connection string names an internal server. It discloses infrastructure to anyone who can read the file.",
                                display=host[:80])

    def internal_host(self, host: str) -> bool:
        if not host or len(host) < 2 or ph.TEMPLATE_REFERENCE.search(host) or host.startswith(("$", "{", "%", "(", ".")):
            return False
        lowered = host.lower()
        if lowered in {"(local)", "(localdb)", "localhost", "127.0.0.1", ".", "::1", "local"} or ph.placeholder_host(lowered):
            return False
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", lowered):
            return bool(PRIVATE_IP.match(lowered))
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,120}", lowered):
            return False
        if "." not in lowered:
            return lowered not in ph.dictionary() and lowered not in {"sqlserver", "sql", "mssql", "postgresql", "mariadb"}
        if INTERNAL_DOMAIN.search(lowered):
            return True
        domains = [d.lower() for d in self.allowlist.get("internal_domains", [])]
        return any(lowered.endswith("." + d) or lowered == d for d in domains)

    def special_files(self, text: str) -> None:
        name = PurePosixPath(self.location.lower()).name
        parts = PurePosixPath(self.location.lower()).parts
        if name == "pg_hba.conf" or name.endswith("pg_hba.conf"):
            for offset, line in enumerate(self.lines, 1):
                match = PG_HBA_LINE.match(line)
                if not match:
                    continue
                kind, database, user, address, method = match[1], match[2], match[3], match[4], match[5] or ""
                if kind == "local":
                    method, address = address, "local socket"
                open_address = address in {"0.0.0.0/0", "::/0", "all", "0.0.0.0/0.0.0.0", "*"} or address.endswith("/0")
                if open_address or (method == "trust" and kind != "local" and address not in {"127.0.0.1/32", "::1/128", "samehost"}):
                    detail = f"{kind} {database} {user} {address} {method}".strip()
                    weak = "; weak md5 scheme" if method == "md5" else "; no password (trust)" if method == "trust" else ""
                    self.record("Security", "pg-hba-open", Judgment(REAL, "PostgreSQL accepts connections from any address" + weak,
                                                                     f"{address} {method}".strip()),
                                detail, offset, severity="high" if method == "trust" else "medium",
                                rationale="pg_hba.conf allows connections from any address. Restrict it to known client networks and use scram-sha-256.",
                                display=detail[:120])
        if "nginx" in name or "nginx" in parts or "sites-available" in parts or "sites-enabled" in parts or name.endswith(".nginx"):
            redirect = bool(NGINX_REDIRECT.search(text))
            for offset, line in enumerate(self.lines, 1):
                if NGINX_AUTOINDEX.search(line):
                    self.record("Security", "web-autoindex", Judgment(REAL, "directory listing enabled"), line.strip(), offset,
                                severity="medium", rationale="Directory listing exposes file names and backups to visitors.", display=line.strip())
                if NGINX_TOKENS.search(line):
                    self.record("Security", "web-server-tokens", Judgment(REAL, "server version disclosed"), line.strip(), offset,
                                severity="low", rationale="The server advertises its version, which helps attackers choose exploits.", display=line.strip())
                if NGINX_LISTEN80.search(line) and not redirect:
                    self.record("Security", "web-plain-http", Judgment(REVIEW, "site served over plain HTTP without a redirect"), line.strip(),
                                offset, severity="low", rationale="A site listens on plain HTTP and does not redirect to HTTPS.", display=line.strip())
        if name in {"httpd.conf", "apache2.conf", ".htaccess"} or "apache2" in parts or "httpd" in parts:
            for offset, line in enumerate(self.lines, 1):
                if APACHE_INDEXES.search(line) and "-Indexes" not in line:
                    self.record("Security", "web-autoindex", Judgment(REAL, "directory listing enabled"), line.strip(), offset,
                                severity="medium", rationale="Directory listing exposes file names and backups to visitors.", display=line.strip())
                if APACHE_TOKENS.search(line):
                    self.record("Security", "web-server-tokens", Judgment(REAL, "server version disclosed"), line.strip(), offset,
                                severity="low", rationale="The server advertises its version, which helps attackers choose exploits.", display=line.strip())
        if name == "sudoers" or "sudoers.d" in parts:
            for offset, line in enumerate(self.lines, 1):
                if SUDO_NOPASSWD.search(line):
                    self.record("Security", "sudoers-nopasswd", Judgment(REAL, "passwordless root access"), line.strip(), offset,
                                severity="medium", rationale="A sudoers rule grants passwordless root access.", display=line.strip()[:120])
        if name in {"crontab", "anacrontab"} or any(part in {"cron.d", "cron.daily", "cron.hourly", "crontabs"} for part in parts):
            entries = [offset for offset, line in enumerate(self.lines, 1) if CRON_LINE.search(line)]
            if entries:
                self.record("Security", "cron-job", Judgment(REAL, f"{len(entries)} scheduled job(s)"), "cron", entries[0], severity="low",
                            rationale="Scheduled jobs on the copied server run commands automatically. Review them for unexpected scripts.",
                            display=f"{len(entries)} scheduled job(s)")

    # -- personal data ----------------------------------------------------------------------------------
    def personal_line(self, line: str, offset: int) -> None:
        role = self.role
        if any(character.isdigit() for character in line):
            for match in SSN_PATTERN.finditer(line):
                value = match[1]
                labeled = bool(ph.SSN_LABEL.search(line))
                judgment = ph.judge_ssn(value, labeled, self.location)
                self.record("PII", "ssn", judgment, value, offset, severity="high",
                            rationale="A Social Security number pattern was evaluated for structure, known examples and context.")
            for match in SSN_BARE.finditer(line):
                judgment = ph.judge_ssn(match[1], True, self.location)
                self.record("PII", "ssn", judgment, match[1], offset, severity="high",
                            rationale="A Social Security number pattern was evaluated for structure, known examples and context.")
            context = bool(ph.CARD_LABEL.search(line))
            for match in (CARD_CANDIDATE.finditer(line) if role in {DATA, DOCUMENT} or re.search(r"(?i)card number|credit card", line) else ()):
                judgment = ph.judge_card(match[1], context, self.location)
                if judgment:
                    self.record("PII", "payment-card", judgment, match[1], offset, severity="high",
                                rationale="A card number passed network prefix, length and checksum validation.")
            if IBAN_LABEL.search(line):
                for match in IBAN.finditer(line):
                    if iban(match[1]):
                        self.record("PII", "iban", Judgment(REVIEW, "IBAN with a valid checksum", "mod-97 valid"), match[1], offset,
                                    severity="high", rationale="A bank account number passed its checksum.")
            for match in ROUTING.finditer(line):
                if aba(match[1]):
                    self.record("PII", "aba-routing", Judgment(REVIEW, "routing number with a valid checksum", "checksum valid"),
                                match[1], offset, severity="medium", rationale="A bank routing number passed its checksum.")
            if re.search(r"(?i)medicare|\bmbi\b", line):
                for match in MBI.finditer(line):
                    self.record("PHI", "medicare-mbi", Judgment(REVIEW, "Medicare beneficiary identifier structure", "structurally valid"),
                                match[1], offset, severity="high", rationale="Value matches the Medicare beneficiary identifier structure.")
        if role in {LOG, NOTEBOOK_OUTPUT} and "@" in line and not COPYRIGHT.search(line):
            for match in ph.EMAIL.finditer(line):
                address = match[0]
                if match[2].casefold().startswith(("odata.", "xml.", "type.")) or address.casefold().endswith((".png", ".jpg", ".svg", ".js", ".css")):
                    continue
                judgment = ph.judge_email(address, self.allowlist)
                if judgment.verdict == REAL:
                    judgment = Judgment(REAL, "employee or personal address in tool output")
                self.record("PII", "email-address", judgment, address, offset, severity="low",
                            rationale="Tool output contains email addresses. Repeated occurrences are grouped.")

    @staticmethod
    def narrative_name(match_text: str) -> str | None:
        """A cued full name, trimmed of trailing non-name words; None when it is not a plausible person name."""
        words = match_text.split()
        while words and words[-1].casefold().strip(".") in NARRATIVE_STOP:
            words.pop()
        if len(words) < 2 or any(word.casefold().strip(".") in NARRATIVE_STOP for word in words):
            return None
        if sum(len(word.strip(".")) > 1 for word in words) < 2:
            return None
        name = " ".join(words)
        return name if ph.judge_name(name).verdict != PLACEHOLDER else None

    def narrative_patients(self, text: str, limit: int = 2000) -> list[tuple[str, int]]:
        """Patient full names named in narrative notes with health information close by: (name, line)."""
        found = []
        for count, match in enumerate(NARRATIVE_NAME.finditer(text)):
            if count >= limit:
                break
            name = self.narrative_name(match[1])
            if not name:
                continue
            window = text[max(0, match.start() - 1500):match.end() + 4000]
            if ICD_IN_TEXT.search(window) or CLINICAL_NARRATIVE.search(window):
                found.append((name, text.count("\n", 0, match.start()) + 1))
        return found

    def narrative_phi(self, text: str) -> None:
        """Clinical notes embedded in source, prose or rendered reports (for example an HTML review page)."""
        if self.member and re.search(r"(?:docProps/|changesInfos/|commentAuthors|/comments\d*\.xml|people\.xml|authors\.xml)", self.member):
            return
        found = self.narrative_patients(text)
        if not found:
            return
        names = list(dict.fromkeys(name for name, _ in found))
        if ph.test_path(self.location) or ph.example_file(self.location):
            judgment = Judgment(PLACEHOLDER, "patient narrative in test or example file")
        else:
            judgment = Judgment(REVIEW, "patient named in a clinical narrative with health information")
        group = self.ensure("PHI", "phi-record", severity="high",
                            rationale="A clinical note names a patient alongside diagnoses or other health information.")
        group["counts"].update({"occurrences": len(found), judgment.verdict: len(names), "rows": len(names), "distinct": len(names)})
        group["reasons"][judgment.reason] = len(names)
        group["rule_verdict"] = judgment.verdict
        group["verdict_reason"] = f"{len(names)} patient(s) named in clinical narrative with health information"
        group["examples"] = [mask("person-name", name) + " + health information" for name in names[:3]]
        group["line"] = found[0][1]
        group["lines"] = sorted({line for _, line in found})[:50]
        raw = self.raw[group["id"]]
        first_lines = {}
        for name, line in found:
            first_lines.setdefault(name, line)
        raw["values"] = [(name, judgment.verdict, line) for name, line in first_lines.items()][:20]
        raw["first_review_line"] = found[0][1]
        self._final = None

    def records_in_text(self, text: str) -> None:
        """Record-level PII and PHI in prose: an identifier and health information in the same paragraph."""
        if self.role == DATA and self.kind not in {"Pickle strings", "Database strings", "Healthcare record", "JSON records"}:
            return
        if self.member and re.search(r"(?:docProps/|changesInfos/|commentAuthors|/comments\d*\.xml|people\.xml|authors\.xml|/revisionInfo)", self.member):
            return  # Office revision and author metadata: work attribution, not personal records.
        paragraphs = re.split(r"\n\s*\n", text) if self.role != LOG else text.splitlines()
        position = 0
        phi = pii = 0
        examples = []
        first_line = None
        for paragraph in paragraphs[:200_000]:
            start = text.find(paragraph, position)
            position = start + len(paragraph) if start >= 0 else position
            if len(paragraph) < 12 or not re.search(r"\d|@", paragraph):
                continue
            identifiers = set()
            for match in SSN_PATTERN.finditer(paragraph):
                if ph.judge_ssn(match[1], bool(ph.SSN_LABEL.search(paragraph)), self.location).verdict in {REAL, REVIEW}:
                    identifiers.add("ssn")
            for match in DOB_LABEL.finditer(paragraph):
                if ph.judge_dob(match[1]).verdict == REAL:
                    identifiers.add("dob")
            for match in MRN_LABEL.finditer(paragraph):
                if re.search(r"\d", match[1]) and ph.judge_mrn(match[1]).verdict == REAL:
                    identifiers.add("mrn")
            for match in NAME_LABEL.finditer(paragraph):
                if ph.judge_name(match[1]).verdict != PLACEHOLDER:
                    identifiers.add("name")
            if any(self.narrative_name(match[1]) for match in NARRATIVE_NAME.finditer(paragraph[:200_000])):
                identifiers.add("name")
                identifiers.add("patient")
            if identifiers and "name" not in identifiers and self.ner and self.role == DOCUMENT:
                try:
                    if any(ph.judge_name(name).verdict != PLACEHOLDER and len(name.split()) >= 2 for name in self.ner(paragraph[:5000])):
                        identifiers.add("name")
                except (ValueError, RuntimeError, MemoryError):
                    pass
            for match in ph.EMAIL.finditer(paragraph):
                if ph.judge_email(match[0], self.allowlist).verdict == REAL:
                    identifiers.add("email")
            for match in ph.PHONE.finditer(paragraph):
                if ph.judge_phone(match[0]).verdict == REAL:
                    identifiers.add("phone")
            if not identifiers:
                continue
            health = (bool(ICD_IN_TEXT.search(paragraph)) or any(match[1] for match in HEALTH_LABEL.finditer(paragraph))
                      or ("patient" in identifiers and bool(CLINICAL_NARRATIVE.search(paragraph))))
            strong = identifiers & {"ssn", "dob", "mrn", "patient"}
            identifiers.discard("patient")
            if self.role in {LOG, NOTEBOOK_OUTPUT} and not strong:
                continue
            line = text.count("\n", 0, max(0, start)) + 1
            if health and (strong or "name" in identifiers):
                phi += 1
            elif len(identifiers) >= 2 and (strong or "name" in identifiers):
                pii += 1
            else:
                continue
            first_line = first_line or line
            if len(examples) < 3:
                examples.append(", ".join(sorted(identifiers)) + (" + health information" if health else ""))
        for count, category, rule, rationale in (
                (phi, "PHI", "phi-record", "A person identifier and health information appear in the same record."),
                (pii, "PII", "pii-record", "Several personal identifiers appear together in the same record.")):
            if count:
                group = self.ensure(category, rule, severity="high", rationale=rationale)
                group["counts"].update({"occurrences": count, REVIEW: count, "rows": count})
                group["rule_verdict"] = REVIEW
                group["verdict_reason"] = f"{count} record(s) combine identifiers" + (" with health information" if rule == "phi-record" else "")
                group["examples"] = examples
                group["line"] = first_line
                group["lines"] = [first_line] if first_line else []
                self._final = None

    def healthcare_format(self, text: str) -> None:
        names, ids, messages = [], [], 0
        if text.lstrip().startswith("MSH|") or "\nMSH|" in text:
            for segment in re.split(r"[\r\n]+", text):
                if segment.startswith("MSH|"):
                    messages += 1
                if segment.startswith("PID|"):
                    fields = segment.split("|")
                    if len(fields) > 5 and fields[5]:
                        names.append(fields[5].replace("^", " ").strip())
                    if len(fields) > 3 and fields[3]:
                        ids.append(fields[3].split("^")[0])
        elif '"resourceType"' in text:
            for match in re.finditer(r'"family"\s*:\s*"([^"]{1,80})"(?:[^}]{0,200}?"given"\s*:\s*\[\s*"([^"]{1,80})")?', text):
                names.append(f"{match[2] or ''} {match[1]}".strip())
            messages = max(1, text.count('"resourceType": "Patient"') + text.count('"resourceType":"Patient"'))
        elif self.kind == "DICOM":
            for line in text.splitlines():
                if line.startswith("PatientName:"):
                    names.append(line.partition(":")[2].replace("^", " ").strip())
                if line.startswith("PatientID:"):
                    ids.append(line.partition(":")[2].strip())
            messages = 1
        elif "NM1*IL" in text or "NM1*QC" in text:
            for match in re.finditer(r"NM1\*(?:IL|QC)\*1\*([^*~]*)\*([^*~]*)", text):
                names.append(f"{match[2]} {match[1]}".strip())
                messages += 1
        elif "<ClinicalDocument" in text:
            for match in re.finditer(r"<patient>.*?<given>([^<]{1,80})</given>.*?<family>([^<]{1,80})</family>", text, re.S):
                names.append(f"{match[1]} {match[2]}")
                messages += 1
        if not names and not ids:
            return
        verdicts = [ph.judge_name(name) for name in names if name] + [ph.judge_mrn(value) for value in ids if value]
        real = [item for item in verdicts if item.verdict in {REAL, REVIEW}]
        if not real:
            judgment = Judgment(PLACEHOLDER, "healthcare record with placeholder patient identifiers")
        elif len(names) >= 3:
            judgment = ph.judge_name_column(names)
            if judgment.verdict == REAL:
                judgment = Judgment(REAL, "healthcare messages with real-looking patient identifiers")
        else:
            judgment = Judgment(REVIEW, "healthcare record with a patient identifier")
        group = self.ensure("PHI", "healthcare-record", severity="high",
                            rationale="A healthcare interchange record contains patient identifiers.")
        group["counts"].update({"occurrences": max(messages, 1), judgment.verdict: max(messages, 1), "rows": max(messages, 1),
                                "distinct": len(set(names))})
        group["rule_verdict"] = judgment.verdict
        group["verdict_reason"] = judgment.reason
        group["examples"] = [mask("person-name", name) for name in names[:3]]
        self.raw[group["id"]]["values"] = [(name, judgment.verdict, None) for name in names[:20]]
        self._final = None

    # -- tables -----------------------------------------------------------------------------------------
    def table(self, name: str, headers: list[str], rows, *, line_offset: int = 1, row_limit: int = 1_000_000,
              total: int | None = None) -> int:
        from .tabular import TableScan

        scan = TableScan(self, name, headers)
        cells = bool(self.custom) and self.kind in {"SQLite", "DuckDB", "Database rows"}
        count = 0
        for line, row in rows:
            if count >= row_limit:
                break
            count += 1
            scan.row(row, line)
            if cells:
                # Database rows have no extracted text, so custom patterns read each text cell.
                for value in row:
                    if isinstance(value, str) and 2 <= len(value) <= 20_000:
                        self.custom_line(value, line)
        scan.finish(count, total)
        return count

    def sql_text(self, text: str) -> None:
        tables: dict[str, object] = {}
        from .tabular import TableScan

        counts: Counter = Counter()
        for row in sql_rows(text):
            if not any(value and value.strip() for value in row.values):
                continue
            scan = tables.get(row.table)
            if scan is None or len(row.columns) != len(scan.headers):
                headers = list(row.columns) if len(row.columns) == len(row.values) else [f"column_{i + 1}" for i in range(len(row.values))]
                scan = tables[row.table] = TableScan(self, row.table, headers, qualified=True)
            counts[row.table] += 1
            if counts[row.table] <= 1_000_000:
                scan.row(list(row.values), row.line)
        for table, scan in tables.items():
            scan.finish(min(counts[table], 1_000_000), counts[table])

    def columns(self, *_args, **_kwargs) -> None:
        """v1 compatibility; table content is analyzed row by row in ``table``."""


def iban(value: str) -> bool:
    expanded = "".join(c if c.isdigit() else str(ord(c) - 55) for c in value[4:] + value[:4])
    return int(expanded) % 97 == 1


def aba(value: str) -> bool:
    return (1 <= int(value[:2]) <= 12 or 21 <= int(value[:2]) <= 32 or 61 <= int(value[:2]) <= 72
            or value.startswith("80")) and sum(int(n) * (3, 7, 1)[i % 3] for i, n in enumerate(value)) % 10 == 0


def luhn(value: str) -> bool:
    return ph.luhn(re.sub(r"\D", "", value))


def sample_column_value(header: str, value: str) -> bool:
    """v1 compatibility for extract.py: True when a value in a sensitive column is a placeholder."""
    kind = column_type(header)
    if kind is None:
        return False
    return judge_column_value(kind, value).verdict in {PLACEHOLDER, NOT_SENSITIVE}


def column_type(header: str) -> str | None:
    normalized = re.sub(r"[^a-z0-9]+", "_", header.strip().casefold()).strip("_")
    for kind, pattern in COLUMN_TYPES:
        if pattern.fullmatch(normalized):
            return kind
    return None


def health_column(header: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", header.strip().casefold()).strip("_")
    return bool(HEALTH_COLUMN.search(normalized))


def care_account(header: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", header.strip().casefold()).strip("_")
    return bool(CARE_ACCOUNT.fullmatch(normalized))


def judge_column_value(kind: str, value: str, allowlist: dict | None = None) -> Judgment:
    value = str(value).strip()
    if not value:
        return Judgment(NOT_SENSITIVE, "empty")
    if kind == "ssn":
        if not re.fullmatch(r"\d{3}-?\d{2}-?\d{4}", value):
            return Judgment(NOT_SENSITIVE, "not an SSN")
        return ph.judge_ssn(value, True)
    if kind == "payment-card":
        judgment = ph.judge_card(value, True)
        return judgment or Judgment(NOT_SENSITIVE, "not a valid card number")
    if kind == "email-address":
        if not ph.EMAIL.fullmatch(value):
            return Judgment(NOT_SENSITIVE, "not an email address")
        return ph.judge_email(value, allowlist)
    if kind == "phone-number":
        if not ph.PHONE.search(value) and len(re.sub(r"\D", "", value)) < 10:
            return Judgment(NOT_SENSITIVE, "not a telephone number")
        return ph.judge_phone(value)
    if kind == "date-of-birth":
        return ph.judge_dob(value)
    if kind in {"mrn", "member-id"}:
        return ph.judge_mrn(value)
    if kind == "person-name":
        return ph.judge_name(value)
    if kind == "postal-address":
        if not re.search(r"\d", value) or len(value) < 8:
            return Judgment(NOT_SENSITIVE, "not a street address")
        if re.search(r"(?i)\b(?:123 main|1 main|example|test|fake|anytown|sample)\b", value):
            return Judgment(PLACEHOLDER, "placeholder address")
        return Judgment(REAL, "street address")
    if kind in {"drivers-license", "passport"}:
        if len(value) < 5 or re.search(r"(?i)test|fake|sample|x{3,}", value) or ph.sequential(re.sub(r"\D", "", value)):
            return Judgment(PLACEHOLDER, "placeholder identifier")
        return Judgment(REAL, "identifier")
    return Judgment(REVIEW, "uncategorized")


def sql_health_context(row: SQLRow) -> bool:
    return bool(PATIENT_TABLE.search(row.table) or any(health_column(header) for header in row.columns))
