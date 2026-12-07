"""Custom patterns, editable false-positive rules, built-in check switches and history clearing (2026-12-05)."""

import json
import sqlite3

from fastapi.testclient import TestClient

from auditor import custom_rules
from auditor.isolation import systemd_args
from auditor.spotcheck import PATTERN_TEST_FILE, RULE_TEST_VALUES
from auditor.jobs import list_jobs, new_id, report_file, scan
from auditor.web import create_app
from test_engine import corpus  # noqa: F401 - pytest fixture
from test_web import ORIGIN, unlock

NAME = "Quentin Zyxwar Fixturely"  # synthetic person used only by these tests
MRN = "QMR-0048213"


def custom_findings(job, title=None):
    return [item for item in job["findings"] if item["rule"] == "custom-pattern" and (title is None or item["title"] == title)]


def test_custom_patterns_run_on_every_file_and_stay_out_of_saved_audits(corpus):
    root, paths = corpus
    (root / "app.py").write_text(f'REVIEWER = "{NAME}"  # source code\n', encoding="utf-8")
    (root / "page.html").write_text(f"<p>Chart {MRN} for {NAME.upper()}</p>\n", encoding="utf-8")
    with sqlite3.connect(root / "clinic.sqlite") as database:
        database.execute("CREATE TABLE visits (note TEXT)")
        database.execute("INSERT INTO visits VALUES (?)", (f"seen as {MRN}",))
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        headers = unlock(client)
        route = "/api/settings/custom-patterns"
        assert client.get(route).status_code == 200 and client.get(route).json() == {"items": []}
        names = {"name": "Named people", "kind": "exact", "values": [NAME, NAME.lower()], "category": "PHI"}
        assert client.post(route, headers=ORIGIN, json=names).status_code == 403
        created = client.post(route, headers=headers, json=names)
        assert created.status_code == 201, created.text
        assert created.json()["values"] == [NAME]  # duplicates differing only by case collapse
        mrn = client.post(route, headers=headers, json={"name": "Clinic MRN", "kind": "format", "pattern": "QMR-#######",
                                                         "severity": "critical"}).json()
        broad = client.post(route, headers=headers, json={"name": "Too broad", "kind": "regex", "pattern": "[0-9]?"})
        assert broad.status_code == 422 and "more specific" in broad.json()["message"]
        invalid = client.post(route, headers=headers, json={"name": "Broken", "kind": "regex", "pattern": "("})
        assert invalid.status_code == 422 and "not valid" in invalid.json()["message"]

    job = scan(paths, root, new_id(), 2, offline=True)
    people = custom_findings(job, "Named people")
    assert {item["path"] for item in people} >= {"app.py", "page.html"}
    assert all(item["verdict"] == "real" and item["category"] == "PHI" for item in people)
    records = custom_findings(job, "Clinic MRN")
    assert {item["path"] for item in records} >= {"page.html", "clinic.sqlite"}
    assert all(item["severity"] == "critical" for item in records)
    saved = paths.job(job["id"]).read_text()
    assert NAME not in saved and NAME.upper() not in saved and MRN not in saved
    assert NAME not in (paths.output / report_file(paths, job).name).read_bytes().decode("latin-1")

    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        headers = unlock(client)
        page = client.get(f"/api/audits/{job['id']}/affected-files").json()
        titles = {issue["title"] for row in page["items"] for issue in row["issues"]}
        assert {"Named people", "Clinic MRN"} <= titles
        source = next(item for item in people if item["path"] == "app.py")
        original = client.post(f"/api/audits/{job['id']}/findings/{source['id']}/original", headers=headers)
        assert original.is_success, original.text
        assert original.json()["items"][0]["value"] == NAME
        # Switching a pattern off removes it from the next audit.
        off = client.put(f"/api/settings/custom-patterns/{mrn['id']}", headers=headers,
                         json={**{key: mrn[key] for key in mrn if key not in {"id", "created"}}, "enabled": False})
        assert off.status_code == 200 and off.json()["enabled"] is False
    later = scan(paths, root, new_id(), 2, offline=True)
    assert not custom_findings(later, "Clinic MRN") and custom_findings(later, "Named people")


def test_false_positive_rules_can_be_added_switched_and_built_in_checks_toggled(corpus):
    root, paths = corpus
    (root / "notes.txt").write_text("Employee SSN 123-45-6789 on file\n", encoding="utf-8")
    custom_rules.create(paths, custom_rules.CustomPatternInput(name="Named people", kind="exact", values=[NAME]))
    (root / "roster.txt").write_text(f"Reviewer {NAME}\n", encoding="utf-8")
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        headers = unlock(client)
        listing = client.get("/api/settings/suppressions").json()
        assert listing["items"] == []
        assert {check["id"] for check in listing["builtin"]} == {"test-paths", "placeholder-secrets",
                                                                 "example-identifiers", "example-emails"}
        assert all(check["enabled"] for check in listing["builtin"])
        family = next(item for item in listing["families"] if item["title"] == "Custom pattern: Named people")
        route = "/api/settings/suppressions"
        everything = client.post(route, headers=headers, json={"rule": "*", "path_pattern": "*", "reason": "hide all"})
        assert everything.status_code == 409
        assert client.post(route, headers=headers, json={"rule": "vendor-key", "reason": "nope"}).status_code == 409
        rule = client.post(route, headers=headers, json={"rule": family["rule"], "custom_id": family["custom_id"],
                                                         "path_pattern": "roster.*", "values": [NAME],
                                                         "reason": "Synthetic reviewer"})
        assert rule.status_code == 201, rule.text
        rule = rule.json()
        assert rule["origin"] == "settings" and rule["enabled"] and rule["values"] == 1
        assert NAME not in (paths.state / "suppressions.json").read_text()  # values are stored as keyed hashes
        # Built-in published-example SSN check off: 123-45-6789 is then judged on structure and its label.
        toggled = client.put("/api/settings/builtin-checks/example-identifiers", headers=headers, json={"enabled": False})
        assert toggled.status_code == 200 and toggled.json()["enabled"] is False
        assert client.get("/api/settings/tools").json()["builtin_fp_disabled"] == ["example-identifiers"]

    job = scan(paths, root, new_id(), 2, offline=True)
    roster = next(item for item in job["findings"] if item["rule"] == "custom-pattern" and item["path"] == "roster.txt")
    assert roster["verdict"] == "placeholder" and roster["verdict_source"] == "operator"
    ssn = next(item for item in job["findings"] if item["rule"] == "ssn" and item["path"] == "notes.txt")
    assert ssn["verdict"] == "real"

    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        headers = unlock(client)
        assert client.patch(f"/api/settings/suppressions/{rule['id']}", headers=headers,
                            json={"enabled": False}).json()["enabled"] is False
        client.put("/api/settings/builtin-checks/example-identifiers", headers=headers, json={"enabled": True})
        assert client.get("/api/settings/tools").json()["builtin_fp_disabled"] == []
    again = scan(paths, root, new_id(), 2, offline=True)
    roster = next(item for item in again["findings"] if item["rule"] == "custom-pattern" and item["path"] == "roster.txt")
    assert roster["verdict"] == "real"
    ssn = next(item for item in again["findings"] if item["rule"] == "ssn" and item["path"] == "notes.txt")
    assert ssn["verdict"] == "placeholder"


def test_new_audit_clears_previous_history_and_keeps_settings(corpus):
    root, paths = corpus
    custom_rules.create(paths, custom_rules.CustomPatternInput(name="Named people", kind="exact", values=[NAME]))
    first = scan(paths, root, new_id(), 2, offline=True)
    assert report_file(paths, first).is_file()
    (paths.state / ("cancel-" + "0" * 24)).touch()
    second = scan(paths, root, new_id(), 2, offline=True, replace_previous=True)
    assert [item["id"] for item in list_jobs(paths)] == [second["id"]]
    assert not report_file(paths, first).exists() and report_file(paths, second).is_file()
    assert not (paths.state / ("cancel-" + "0" * 24)).exists()
    assert custom_rules.load(paths) and (paths.state / "custom-patterns.json").is_file()


def test_transient_units_keep_the_journal_quiet():
    background = systemd_args("auditor-job-x", (), pipe=False)
    piped = systemd_args("auditor-scan-x", (), pipe=True)
    for args in (background, piped):
        assert "LogLevelMax=warning" in args
    assert "StandardOutput=null" in background and "StandardError=null" in background
    assert "StandardOutput=null" not in piped  # the worker's sanitized messages travel over its stdout pipe
    # Custom pattern values are passed by file path, never on the command line.
    assert json.dumps(NAME) not in " ".join(background)


def test_rule_test_explains_problems_and_shows_the_effect_on_a_sample(corpus):
    root, paths = corpus
    (root / "exports").mkdir()
    (root / "exports" / "people.csv").write_text("name,ssn\nAlpha,078-05-1121\nBravo,219-09-9998\n", encoding="utf-8")
    (root / "roster.txt").write_text(f"Reviewer {NAME}\n", encoding="utf-8")
    custom_rules.create(paths, custom_rules.CustomPatternInput(name="Named people", kind="exact", values=[NAME]))
    route = "/api/settings/suppressions/test"
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        headers = unlock(client)
        families = client.get("/api/settings/suppressions").json()["families"]
        ssn_family = next(item for item in families if item["rule"] == "ssn")
        assert ssn_family["examples"]["column"] == "e.g. ssn" and ssn_family["examples"]["uses_column"]
        debug = next(item for item in families if item["rule"] == "debug-enabled")
        assert not debug["examples"]["uses_values"] and debug["examples"]["values"].startswith("Usually empty")
        assert client.post(route, headers=ORIGIN, json={"rule": "ssn"}).status_code == 403

        def test(**draft):
            response = client.post(route, headers=headers, json={"rule": "ssn", "reason": "Fake test values", **draft})
            assert response.status_code == 200, response.text
            assert response.headers["cache-control"] == "no-store"
            assert not (paths.state / RULE_TEST_VALUES).exists()  # listed values are never left behind
            return response.json()

        # Syntax and logic problems are explained per field, and nothing is scanned.
        broken = test(rule="vendor-key", path_pattern="/exports/*", reason="")
        assert broken["status"] == "error" and broken["sample"] is None
        text = " ".join(broken["problems"])
        assert "never be hidden" in text and "leading /" in text and "Reason:" in text
        assert test(rule="*", path_pattern="*")["status"] == "error"
        # A path that matches no file; letter case is called out.
        nothing = test(path_pattern="EXPORTS/*")
        assert nothing["status"] == "warning" and "matches none" in nothing["warnings"][0]
        assert "case" in nothing["warnings"][0]
        # The sample has no findings of the chosen type.
        other = test(rule="iban", path_pattern="exports/*")
        assert other["status"] == "warning" and "No Bank account numbers (IBAN) findings" in other["warnings"][0]
        # Column and values that do not match explain why nothing would be hidden.
        column = test(path_pattern="exports/*", column="social")
        assert column["sample"]["family_findings"] >= 1 and column["sample"]["would_hide"] == 0
        assert "columns seen: ssn" in column["warnings"][0]
        values = test(path_pattern="exports/*", values=["111-11-1111"])
        assert values["sample"]["would_hide"] == 0 and "values you listed" in values["warnings"][0]
        assert any("“111-11-1111” does not appear in any of the 1 matching files" in item for item in values["warnings"])
        # The operator sees the detected values exactly as found, to copy the precise value a rule must equal.
        shown = {item["value"] for item in values["sample"]["detected_values"]}
        assert shown == {"078-05-1121", "219-09-9998"}
        assert values["sample"]["examples"][0]["values"][0]["value"] in shown
        # Part of a longer detected value: the whole value to list is named.
        part = test(path_pattern="exports/*", values=["05-1121"])
        assert part["sample"]["files_with_values"] == 1
        assert any("“05-1121” is part of the detected value “078-05-1121”" in item for item in part["warnings"]), part
        # Detected, but as another finding type.
        wrong = test(rule="iban", path_pattern="exports/*", values=["078-05-1121"])
        assert any("detected, but as Social Security numbers" in item for item in wrong["warnings"]), wrong
        # One listed value hides the whole finding, including values not listed: the test warns.
        one = test(path_pattern="exports/*", values=["078-05-1121"])
        assert one["sample"]["would_hide"] == 1 and any("values you did not list" in item for item in one["warnings"])
        assert {item["value"] for item in one["sample"]["detected_values"] if item["listed"]} == {"078-05-1121"}
        # A working rule: hides the column's findings and shows their values.
        works = test(path_pattern="exports/*.csv", column="SSN")
        assert works["sample"]["would_hide"] >= 1 and works["sample"]["matching_files"] == 1
        assert "would hide" in works["summary"] and all(row["hidden"] for row in works["sample"]["examples"])
        # Custom pattern rule with the exact value: the value is matched through its keyed hash.
        family = next(item for item in families if item["title"] == "Custom pattern: Named people")
        custom = test(rule="custom-pattern", custom_id=family["custom_id"], path_pattern="roster.txt", values=[f" {NAME} "])
        assert custom["sample"]["would_hide"] == 1, custom
        assert any("spaces at the start or end" in note for note in custom["notes"])
        assert any("single file roster.txt" in note for note in custom["notes"])
        # Nothing was saved.
        assert client.get("/api/settings/suppressions").json()["items"] == []


def test_pattern_test_explains_fields_and_shows_actual_matches(corpus):
    root, paths = corpus
    (root / "notes").mkdir()
    (root / "notes" / "chart.txt").write_text(f"Intro\nChart {MRN} reviewed by {NAME}\nqmr 0048213 typo\n", encoding="utf-8")
    route = "/api/settings/custom-patterns/test"
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        headers = unlock(client)
        assert client.post(route, headers=ORIGIN, json={"kind": "exact"}).status_code == 403

        def test(**draft):
            response = client.post(route, headers=headers, json={"name": "Chart number", **draft})
            assert response.status_code == 200, response.text
            assert response.headers["cache-control"] == "no-store"
            assert not (paths.state / PATTERN_TEST_FILE).exists()  # the draft is never left behind
            return response.json()

        # Field problems are explained and nothing is searched.
        empty = test(kind="exact", values=[], name="")
        assert empty["status"] == "error" and empty["sample"] is None
        assert "Grey text" in empty["problems"][0] and any(item.startswith("Name:") for item in empty["warnings"])
        assert "look-ahead" in test(kind="regex", pattern=r"(?<=QMR-)\d{7}")["problems"][0]
        assert "matches empty or one-character" in test(kind="regex", pattern="[0-9]*")["problems"][0]
        # A valid format that uses 9 for "a digit" matches only literal 9s: the test says so and suggests #.
        nines = test(kind="format", pattern="QMR-9999999")
        assert any("Did you mean “QMR-#######”" in item for item in nines["warnings"])
        assert nines["sample"]["matches"] == 0 and any("No match" in item for item in nines["warnings"])
        # Too broad: a digits-only format also matches ordinary text such as years.
        broad = test(kind="format", pattern="####")
        assert any("ordinary text" in item and "a year" in item for item in broad["warnings"])
        # A working format: the actual value, its line and the highlighted text, confirmed by the audit engine.
        works = test(kind="format", pattern="QMR-#######")
        sample = works["sample"]
        assert sample["files_with_matches"] == 1 and sample["matches"] == 1 and sample["values"][0]["value"] == MRN
        example = sample["examples"][0]
        assert example["path"] == "notes/chart.txt" and example["line"] == 2
        assert example["text"][example["start"]:example["end"]] == MRN
        assert sample["audit_findings"] == 1 and sample["audit"][0]["values"] == [MRN]
        assert any("“QMR-”, then 7 digits" in item for item in works["notes"])
        # Letter case: a case-sensitive exact value with the wrong case finds nothing and says why.
        cased = test(kind="exact", values=[NAME.upper()], case_sensitive=True)
        assert cased["sample"]["matches"] == 0 and any("letter case were ignored" in item for item in cased["warnings"])
        # Values a built-in check already reports are pointed out.
        ssn = test(kind="format", pattern="###-##-####", category="PII")
        assert any("Social Security" in kind for row in ssn["sample"]["audit"] for kind in row["also_reported_as"]), ssn
        # Editing a saved pattern applies the false-positive rules that target it.
        saved = custom_rules.create(paths, custom_rules.CustomPatternInput(name="Chart number", kind="format", pattern="QMR-#######"))
        client.post("/api/settings/suppressions", headers=headers,
                    json={"rule": "custom-pattern", "custom_id": saved.id, "path_pattern": "notes/*", "values": [],
                          "verdict": "placeholder", "reason": "Synthetic chart"}).raise_for_status()
        edited = test(kind="format", pattern="QMR-#######", pattern_id=saved.id)
        assert edited["sample"]["hidden_by_rules"] == 1 and edited["sample"]["audit"][0]["hidden"]
        # Nothing new was saved.
        assert [item.id for item in custom_rules.load(paths)] == [saved.id]
