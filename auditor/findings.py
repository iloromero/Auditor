"""File-oriented audit summaries shared by the dashboard and report (v2: grouped findings with verdicts)."""

from collections import Counter, defaultdict

from .detect import SEVERITIES, file_member

VISIBLE = {"real", "review"}
HIDDEN = {"placeholder", "not_sensitive"}
VERDICT_LABELS = {"real": "Real", "review": "Needs review", "placeholder": "Placeholder", "not_sensitive": "Not sensitive"}
LABELS = {
    "ssn": "Social Security numbers", "payment-card": "Payment card numbers", "person-name": "Person names",
    "date-of-birth": "Dates of birth", "mrn": "Medical record numbers", "member-id": "Member or patient identifiers",
    "email-address": "Email addresses", "phone-number": "Telephone numbers", "postal-address": "Postal addresses",
    "phi-record": "Health records with person identifiers", "pii-record": "Records combining personal identifiers",
    "healthcare-record": "Healthcare messages with patient identifiers", "medicare-mbi": "Medicare beneficiary identifiers",
    "credential-assignment": "Credential in configuration or code", "credential-column": "Credentials stored in a table column", "credential-url": "Credential embedded in a connection URL",
    "vendor-key": "Vendor-format API key", "private-key": "Private key", "jwt": "JSON Web Token",
    "secret-pattern": "Credential pattern from a rule pack", "credential-file": "Credential store file",
    "default-credential-documented": "Default credential documented", "pg-hba-open": "PostgreSQL open to any address",
    "tls-verification-disabled": "TLS certificate verification disabled",
    "insecure-request-warning": "Unverified HTTPS requests in committed output", "internal-hostname": "Internal server named",
    "debug-enabled": "Debug mode enabled", "web-autoindex": "Directory listing enabled", "web-server-tokens": "Server version disclosed",
    "web-plain-http": "Site served over plain HTTP", "sudoers-nopasswd": "Passwordless sudo", "cron-job": "Scheduled jobs",
    "authorized-keys": "SSH authorized keys", "database-file": "Database file found",
    "unsafe-serialized-object": "Pickle or joblib file", "osv-dependency": "Vulnerable dependency (OSV)",
    "world-readable": "Sensitive file readable by other users", "web-backup": "Backup in a public web directory",
    "web-git": "Git metadata in a public web directory", "export-like-name": "Export-like file name",
    "possible-web-shell": "Possible web shell", "recent-upload-script": "Recently modified upload script",
    "iban": "Bank account numbers (IBAN)", "aba-routing": "Bank routing numbers",
    "custom-pattern": "Custom pattern",
}
ACTIONS = {
    "osv-dependency": "Upgrade the pinned dependency to a fixed version and rebuild the affected application.",
    "web-backup": "Move the file outside the public web root, block direct download, and check access logs.",
    "web-git": "Remove repository metadata from the deployed tree and block requests for hidden files.",
    "world-readable": "Limit file permissions to the service account and authorized operators.",
    "export-like-name": "Check who can access the export. Remove unnecessary copies or move the file to restricted storage.",
    "default-credential-documented": "Make sure deployments replace the documented default before going live.",
    "credential-url": "Rotate the embedded credential and move it into the service's secret store.",
    "credential-assignment": "Rotate the credential and load it from a secret store or environment at run time.",
    "vendor-key": "Revoke the key with the vendor now, issue a new one, and remove it from files and history.",
    "private-key": "Treat the key as compromised: replace it, revoke certificates that use it, and remove the file.",
    "pg-hba-open": "Restrict pg_hba.conf to known client networks and use scram-sha-256 instead of md5 or trust.",
    "tls-verification-disabled": "Enable certificate verification; trust an internal CA bundle instead of disabling checks.",
    "insecure-request-warning": "Clear committed outputs and fix the code path that disables verification.",
    "internal-hostname": "Remove production server names from shared files or keep them in deployment-specific configuration.",
    "debug-enabled": "Disable debug mode in deployed configuration and check what previous responses may have exposed.",
    "database-file": "Confirm the database belongs here; remove copies that are not needed.",
    "unsafe-serialized-object": "Do not load untrusted pickle or joblib files; remove committed copies of internal data.",
    "email-address": "Clear committed tool output that embeds employee accounts.",
    "possible-web-shell": "Review the flagged file with the system owner and isolate the host if unauthorized code is confirmed.",
}


def severity(item: dict) -> str:
    return item["severity"]


def verdict(item: dict) -> str:
    return item.get("verdict") or ("placeholder" if item.get("likely_test") else "real")


def location(item: dict) -> str:
    parts = [item["path"] or "(input root)", item.get("member")]
    if item.get("line"):
        parts.append(f"line {item['line']}")
    if item.get("column"):
        parts.append(item["column"])
    return " · ".join(part for part in parts if part)


def member_file(item: dict) -> str:
    return file_member(item.get("member") or "", item.get("kind") or "")


def file_key(item: dict) -> tuple[str, str]:
    return item["file_id"], item.get("archive_file_ref") or member_file(item)


def example(item: dict) -> str:
    examples = item.get("examples") or []
    return ", ".join(examples[:3]) if examples else item.get("evidence", "")


def action(item: dict) -> str:
    if verdict(item) in HIDDEN:
        return "No action needed unless this placeholder is used by a live system."
    return ACTIONS.get(item["rule"], item["remediation"])


def sort_key(item: dict) -> tuple:
    return (verdict(item) not in VISIBLE, SEVERITIES.index(severity(item)), verdict(item) != "real",
            item["path"], item.get("line") or 0, item["id"])


def count_text(item: dict) -> str:
    counts = item.get("counts") or {}
    parts = [f"{counts.get('occurrences', 0):,} occurrence(s)"]
    if counts.get("distinct"):
        parts.append(f"{counts['distinct']:,} distinct")
    if counts.get("rows"):
        parts.append(f"{counts['rows']:,} real-looking rows")
    if counts.get("placeholder"):
        parts.append(f"{counts['placeholder']:,} placeholder")
    return "; ".join(parts)


def issue(item: dict) -> dict:
    review = item.get("model_review") or {}
    final = review.get("final") or {}
    return {
        "category": item["category"], "severity": severity(item), "rule": item["rule"],
        "title": item.get("title") or LABELS.get(item["rule"], item["rule"].replace("-", " ").capitalize()),
        "count": (item.get("counts") or {}).get("occurrences", 1) or 1, "rationale": item["rationale"],
        "remediation": action(item), "confidence": item["confidence"],
        "source": ", ".join(item.get("sources") or [item["source"]]), "example": example(item),
        "location": location(item), "finding_id": item["id"], "likely_test": verdict(item) in HIDDEN,
        "verdict": verdict(item), "verdict_label": VERDICT_LABELS[verdict(item)],
        "verdict_reason": item.get("verdict_reason") or "", "verdict_source": item.get("verdict_source", "rules"),
        "counts": count_text(item), "column": item.get("column"),
        "model": final.get("model"), "model_verdict": final.get("verdict"),
        "agreement": review.get("agreement"), "related": len(item.get("related") or []),
        "approximate": bool(item.get("approximate")), "deep": item.get("deep"),
    }


def groups(findings: list[dict], order: str = "severity") -> list[dict]:
    files = defaultdict(list)
    for item in findings:
        files[file_key(item)].append(item)
    output = []
    for key, items in files.items():
        ordered = sorted(items, key=sort_key)
        output.append({
            "file_key": "|".join(key), "path": items[0]["path"] or "(input root)", "member": member_file(items[0]) or None,
            "severity": min((severity(item) for item in items), key=SEVERITIES.index),
            "count": len(items), "issues": [issue(item) for item in ordered],
            "verdict": "real" if any(verdict(i) == "real" for i in items) else "review" if any(verdict(i) == "review" for i in items) else verdict(items[0]),
        })
    return sorted(output, key=lambda row: (SEVERITIES.index(row["severity"]) if order == "severity" else 0,
                                           row["verdict"] != "real", row["path"], row["member"] or "", row["file_key"]))


def category_totals(findings: list[dict], verdicts: set[str] | None = None):
    verdicts = verdicts or VISIBLE
    counts = Counter()
    files = defaultdict(set)
    for item in findings:
        if verdict(item) not in verdicts:
            continue
        category = item["category"]
        counts[category, severity(item)] += 1
        files[category].add(file_key(item))
    return counts, {category: len(keys) for category, keys in files.items()}


def verdict_counts(findings: list[dict]) -> dict:
    counter = Counter(verdict(item) for item in findings)
    return {name: counter.get(name, 0) for name in VERDICT_LABELS}


def placeholder_reasons(findings: list[dict]) -> list[tuple[str, int]]:
    counter = Counter()
    for item in findings:
        if verdict(item) in HIDDEN:
            counter[item.get("verdict_reason") or "placeholder"] += 1
    return counter.most_common()


def comparison(current: list[dict], previous: list[dict] | None) -> dict | None:
    """New, fixed and unchanged visible findings relative to the previous audit of the same scope."""
    if previous is None:
        return None
    now = {item["id"] for item in current if verdict(item) in VISIBLE}
    before = {item["id"] for item in previous if verdict(item) in VISIBLE}
    return {"new": len(now - before), "fixed": len(before - now), "unchanged": len(now & before),
            "new_ids": sorted(now - before)[:500], "fixed_ids": sorted(before - now)[:500]}
