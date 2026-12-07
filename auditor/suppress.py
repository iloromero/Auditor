"""Operator "Mark as false positive" rules (v2 section 9).

A suppression stores the relative file path, the rule, an optional column and either the value HMAC of the finding or
a path pattern, with a reason and date. Future audits apply it. Suppressions only produce the Placeholder or Not
sensitive verdicts, and never apply to vendor-format keys or private keys.

Rules come from "Mark as false positive" on a finding or are added in Settings. A Settings rule names a rule family
(or every family, "*"), a path glob and optionally exact values. Values are stored only as installation-keyed HMACs,
the same opaque references findings carry, so the rule file never holds the original values. Each rule can be
switched off without deleting it.
"""

from __future__ import annotations

import fnmatch
import secrets
from datetime import datetime, timezone

from .config import Paths, read_json, write_json
from .placeholder import NOT_SENSITIVE, PLACEHOLDER

NEVER = {"vendor-key", "private-key"}
ANY_RULE = "*"
LIMIT = 2000


def load(paths: Paths) -> list[dict]:
    data = read_json(paths.state / "suppressions.json", [])
    return data if isinstance(data, list) else []


def value_reference(key: bytes, value: str) -> str:
    """The opaque reference Observations.record gives the same value (see detect.opaque)."""
    from .detect import opaque

    return opaque(key, "value", value.strip().casefold())


def create_manual(paths: Paths, *, rule: str, pattern: str, values: list[str], column: str | None, verdict: str,
                  reason: str, custom_id: str | None = None) -> dict:
    if rule in NEVER:
        raise ValueError("Vendor-format keys and private keys cannot be suppressed.")
    if verdict not in {PLACEHOLDER, NOT_SENSITIVE}:
        raise ValueError("Suppressions mark findings as placeholder or not sensitive.")
    pattern = pattern.strip() or "*"
    if rule == ANY_RULE and pattern == "*" and not values:
        raise ValueError("A rule for every finding in every file would hide the whole audit. Add a path or values.")
    key = paths.evidence_key()
    stored = {
        "id": secrets.token_hex(12), "path": None, "pattern": pattern, "member": None, "rule": rule,
        "column": column or None, "value_refs": sorted({value_reference(key, value) for value in values if value.strip()})[:50],
        "verdict": verdict, "reason": " ".join(reason.split())[:300], "enabled": True, "origin": "settings",
        "custom_id": custom_id, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    rules = load(paths)
    rules.append(stored)
    save(paths, rules)
    return stored


def set_enabled(paths: Paths, rule_id: str, enabled: bool) -> dict | None:
    rules = load(paths)
    for rule in rules:
        if rule.get("id") == rule_id:
            rule["enabled"] = enabled
            save(paths, rules)
            return rule
    return None


def save(paths: Paths, rules: list[dict]) -> None:
    paths.prepare()
    write_json(paths.state / "suppressions.json", rules[-LIMIT:])


def create(paths: Paths, finding: dict, reason: str, verdict: str = PLACEHOLDER, *, pattern: str | None = None) -> dict:
    if finding["rule"] in NEVER:
        raise ValueError("Vendor-format keys and private keys cannot be suppressed.")
    if verdict not in {PLACEHOLDER, NOT_SENSITIVE}:
        raise ValueError("Suppressions mark findings as placeholder or not sensitive.")
    rule = {
        "id": secrets.token_hex(12), "path": None if pattern else finding["path"], "pattern": pattern,
        "member": finding.get("member"), "rule": finding["rule"], "column": finding.get("column"),
        "value_refs": [] if pattern else list(finding.get("value_refs") or [])[:50],
        "verdict": verdict, "reason": " ".join(reason.split())[:300], "enabled": True, "origin": "finding",
        "custom_id": finding.get("custom_id"), "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    rules = load(paths)
    rules.append(rule)
    save(paths, rules)
    return rule


def delete(paths: Paths, rule_id: str) -> bool:
    rules = load(paths)
    kept = [rule for rule in rules if rule.get("id") != rule_id]
    save(paths, kept)
    return len(kept) != len(rules)


def matches(rule: dict, finding: dict) -> bool:
    if finding["rule"] in NEVER or rule.get("enabled") is False:
        return False
    if rule.get("rule") not in {ANY_RULE, finding["rule"]}:
        return False
    if rule.get("custom_id") and rule["custom_id"] != finding.get("custom_id"):
        return False
    if rule.get("pattern"):
        if not fnmatch.fnmatchcase(finding["path"], rule["pattern"]):
            return False
    elif rule.get("path") != finding["path"] or (rule.get("member") or None) != (finding.get("member") or None):
        return False
    if rule.get("origin") == "settings":
        if rule.get("column") and (rule["column"].casefold() != (finding.get("column") or "").casefold()):
            return False
    elif (rule.get("column") or None) != (finding.get("column") or None):
        return False
    references = set(rule.get("value_refs") or [])
    if references and not references & set(finding.get("value_refs") or []):
        return False
    return True


def apply_to(finding: dict, rule: dict) -> None:
    finding["verdict"] = rule["verdict"]
    finding["verdict_source"] = "operator"
    finding["verdict_reason"] = f"Marked as false positive on {rule['created'][:10]}: {rule['reason']}"
    finding["suppression_id"] = rule["id"]
    finding["likely_test"] = True
    finding.setdefault("base_severity", finding["severity"])
    finding["severity"] = "low"


def apply_suppressions(paths: Paths, job: dict, findings: dict) -> int:
    rules = load(paths)
    applied = 0
    for finding in findings.values():
        for rule in rules:
            if matches(rule, finding):
                apply_to(finding, rule)
                applied += 1
                break
    job["suppressions_applied"] = applied
    return applied
