"""Every example in AGENT_PROMPT_V2.md section 2, against the deterministic placeholder engine."""

from datetime import date

import pytest

from auditor import placeholder as ph
from auditor.detect import Observations
from auditor.tool_settings import ToolSettings, allowlist

HIDDEN = {"placeholder", "not_sensitive"}


def groups(path: str, text: str, kind: str = "Text"):
    observations = Observations(b"k" * 32, path, "", kind, allowlist=allowlist(ToolSettings()), text_hint=text)
    observations.text(text)
    return observations.findings


def visible(path: str, text: str, kind: str = "Text"):
    return [item for item in groups(path, text, kind) if item["verdict"] in {"real", "review"}]


# --- Secrets: only literal values count ------------------------------------------------------------
@pytest.mark.parametrize("line", [
    'password = request.form["password"]', "login(password=password)", "token = get_token(session)",
    'key = os.environ["API_KEY"]', "secret = self.settings.secret", "api_key = config.api_key",
    "const token = process.env.API_TOKEN;", 'password = os.getenv("DB_PASSWORD")',
    'password = f"{user}:{suffix}"', "api_key: str", "def connect(password: Optional[str] = None):",
    'url = "postgresql://%(user)s:%(password)s@%(host)s/db"', "# password = 'commented-out-value-123'",
])
def test_code_references_are_never_values(line):
    assert visible("src/app.py", line + "\n") == []


@pytest.mark.parametrize("line", [
    "DB_PASSWORD=${DB_PASSWORD}", "API_KEY={{ vault_api_key }}", "PASSWORD=<password>", "TOKEN=$TOKEN",
    "SECRET=%(secret)s",
])
def test_template_references_are_not_values(line):
    assert visible("deploy/app.env", line + "\n") == []


@pytest.mark.parametrize("value", [
    "", "pwd", "pass", "password", "passkey", "user", "admin", "root", "test", "secret", "changeme", "default",
    "xxxxxxxxxx", "**********", "TODO", "#TODO", "TBD", "none", "null", "your_api_key_here", "REPLACE_ME",
    "<api-key>", "example-key-123", "dummy-secret-value", "fake_token_123", "sample-password", "acme-test-token",
    "minioadmin", "postgres", "guest", "short1", "aaaaaaaaaaaa", "12345678", "sunshine",
])
def test_placeholder_secret_values(value):
    assert ph.judge_secret(value, "DB_PASSWORD").verdict in HIDDEN


def test_value_equal_to_key_and_low_entropy():
    assert ph.judge_secret("db_password", "DB_PASSWORD").verdict in HIDDEN
    assert ph.judge_secret("abababababababab", "API_KEY").verdict in HIDDEN
    assert ph.judge_secret("Vq8#zK2m!Lp9xR4t", "DB_PASSWORD").verdict == "real"


@pytest.mark.parametrize("url", [
    "postgresql://user:pass@db.example/app", "postgresql://app:Xk9mPq2vLrTz@localhost:5432/app",
    "mysql://root:Xk9mPq2vLrTz@127.0.0.1/db", "postgresql://app:Xk9mPq2vLrTz@db/app",
    "postgresql://app:Xk9mPq2vLrTz@database/app", "postgresql://app:Xk9mPq2vLrTz@host/app",
    "postgresql://app:Xk9mPq2vLrTz@example.org/app", "postgresql://app:Xk9mPq2vLrTz@api.test/app",
    "postgresql://app:Xk9mPq2vLrTz@svc.invalid/app", "postgresql://app:Xk9mPq2vLrTz@192.0.2.10/app",
    "postgresql://app:Xk9mPq2vLrTz@[2001:db8::1]/app", "postgresql://app:changeme@prod-db.corp.local/app",
    "mssql+pyodbc://user%20name:pa%20ss@example.org/db",
])
def test_placeholder_connection_urls(url):
    assert ph.judge_connection_url(url).verdict in HIDDEN


def test_connection_url_assembled_from_variables_and_real_url():
    assert ph.judge_connection_url("postgresql://${USER}:${PASS}@${HOST}/db").verdict == "not_sensitive"
    assert visible("src/settings.py", 'URL = f"postgresql://{user}:{password}@{host}/db"\n') == []
    assert ph.judge_connection_url("postgresql://svc:Vq8zK2mLp9xR4tWb@sql-prod-3.hospital.auditor.alt/db").verdict == "real"


@pytest.mark.parametrize("key", [
    "AKIAQ3EGRV4XWT7ZK2NA", "ASIAQ3EGRV4XWT7ZK2NA", "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", "github_pat_" + "A1b2" * 16,
    "xoxb-123456789012-abcdefABCDEF1234", "sk_live_" + "4fK9q2LmZ8xPw3Rt7Yv1Nb6c", "AIza" + "SyB4fK9q2LmZ8xPw3Rt7Yv1Nb6cQe5Hj0Ux",
    "sk-proj-" + "Xq9fK2Lm8Zp3Rt7Yv1Nb6cQe5Hj0UxWs4Dg2Kl9Mn", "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",
])
def test_vendor_keys_stay_real(key):
    assert ph.judge_secret(key, "TOKEN").verdict == "real"
    assert [item["verdict"] for item in groups("tests/fixtures/app.env", f"TOKEN={key}\n")
            if item["rule"] == "vendor-key"] == ["real"]


def test_vendor_examples_and_private_key_templates_are_placeholders():
    assert ph.judge_secret("AKIAIOSFODNN7EXAMPLE", "AWS_ACCESS_KEY_ID").verdict == "placeholder"
    template = "-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----\n"
    assert [item["verdict"] for item in groups("Create .PEM File With SSH Key", template)] == ["placeholder"]
    body = "\n".join("MIIEpAIBAAKCAQEA" + "q8ZK2mLp9xR4tWb7nE1vYc3Hj5Ux0Ds6Fg" for _ in range(8))
    real = groups("keys/id_rsa", f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\n")
    assert [item["verdict"] for item in real if item["rule"] == "private-key"] == ["real"]


def test_default_credential_in_example_file_is_low_security():
    found = groups("app/.env.example", "MINIO_ROOT_PASSWORD=minioadmin\nDB_PASSWORD=pwd\n")
    default = [item for item in found if item["rule"] == "default-credential-documented"]
    assert default and default[0]["category"] == "Security" and default[0]["severity"] == "low"
    assert all(item["verdict"] in HIDDEN for item in found if item["category"] == "Secrets")


# --- SSNs -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("value", [
    "000-12-3456", "666-12-3456", "912-34-5678", "123-00-3456", "123-12-0000", "078-05-1120", "219-09-9999",
    "123-45-6789", "987-65-4320", "987-65-4325", "987-65-4329", "234-56-7890", "111-11-1111",
])
def test_ssn_placeholders(value):
    assert ph.judge_ssn(value, labeled=True).verdict == "placeholder"


def test_ssn_real_needs_structure_and_context():
    assert ph.judge_ssn("381-46-1703", labeled=True).verdict == "real"
    assert ph.judge_ssn("381-46-1703", labeled=False).verdict == "review"
    assert ph.judge_ssn("381-46-1703", labeled=False, path="tests/test_ids.py").verdict == "placeholder"
    found = groups("exports/note.txt", "SSN: 381-46-1703\n")
    assert [item["verdict"] for item in found if item["rule"] == "ssn"] == ["real"]


# --- Payment cards --------------------------------------------------------------------------------
def test_cards():
    assert ph.judge_card("4111111111111111", True).verdict == "placeholder"
    assert ph.judge_card("4242 4242 4242 4242", True).verdict == "placeholder"
    assert ph.judge_card("5555555555554444", True).verdict == "placeholder"
    assert ph.judge_card("4532015112830366", context=False) is None  # bare digits: not a finding
    assert ph.judge_card("4532015112830366", context=True).verdict == "real"
    assert ph.judge_card("4532 0151 1283 0366", context=False).verdict == "real"  # 4-4-4-4 grouping
    assert ph.judge_card("1234567812345670", context=True) is None  # no network prefix
    assert ph.judge_card("4532015112830367", context=True) is None  # Luhn fails
    assert ph.judge_card("378282246310005", context=True).verdict == "placeholder"


@pytest.mark.parametrize("path,text,kind", [
    ("app/ids.py", "ORDER = 4532015112830366\n", "Text"),
    ("notebooks/run.ipynb", "4532 0151 1283 0366  0.25  0.75\n", "Notebook output"),
    ("bun.lock", '"integrity": "4532015112830366"\n', "Text"),
    ("book.xlsx", "numFmt 4532015112830366\n", "Office XML"),
])
def test_bare_digits_in_code_notebooks_locks_and_styles_are_not_cards(path, text, kind):
    member = "xl/styles.xml" if kind == "Office XML" else ""
    observations = Observations(b"k" * 32, path, member, kind, text_hint=text)
    observations.text(text)
    assert not [item for item in observations.findings if item["rule"] == "payment-card" and item["verdict"] in {"real", "review"}]


# --- Phones and emails ----------------------------------------------------------------------------
def test_phones_and_emails():
    assert ph.judge_phone("555-0100").verdict == "placeholder"
    assert ph.judge_phone("(304) 555-0142").verdict == "placeholder"
    assert ph.judge_phone("(304) 011-4411").verdict == "real"
    for address in ("support@example.com", "a@example.org", "x@corp.example", "dev@api.test", "x@host.invalid",
                    "test@hospital.auditor.alt", "user@hospital.auditor.alt", "foo@hospital.auditor.alt"):
        assert ph.judge_email(address).verdict in HIDDEN, address
    rules = allowlist(ToolSettings(role_addresses=["helpdesk"], allowed_domains=["notify.hospital.auditor.alt"]))
    assert ph.judge_email("noreply@hospital.auditor.alt", rules).verdict == "not_sensitive"
    assert ph.judge_email("helpdesk@hospital.auditor.alt", rules).verdict == "not_sensitive"
    assert ph.judge_email("jsmith@notify.hospital.auditor.alt", rules).verdict == "not_sensitive"
    assert ph.judge_email("jane.marlowe@hospital.auditor.alt", rules).verdict == "real"


def test_employee_addresses_group_per_file_with_count():
    text = "\n".join(["Saved C:\\Users\\jmarlowe@hospital.auditor.alt\\out.csv"] * 50 + ["by kpatel@hospital.auditor.alt"])
    found = [item for item in groups("tools/sweep.json", text) if item["rule"] == "email-address"]
    assert len(found) == 1
    assert found[0]["severity"] == "low" and found[0]["category"] == "PII"
    assert found[0]["counts"]["occurrences"] == 51 and found[0]["counts"]["distinct"] == 2


# --- Names, dates of birth, MRNs ------------------------------------------------------------------
def test_names():
    for name in ("John Doe", "Jane Doe", "Test Patient", "Foo Bar", "Patient 001", "Name1"):
        assert ph.judge_name(name).verdict == "placeholder", name
    assert ph.judge_name_column(["John Doe"] * 30).verdict == "placeholder"
    assert ph.judge_name_column([f"Patient {n:03d}" for n in range(30)]).verdict == "placeholder"
    faker = ["James Smith", "Mary Johnson", "Robert Williams", "Patricia Brown", "John Jones", "Linda Garcia",
             "Michael Miller", "Barbara Davis", "William Rodriguez", "Elizabeth Martinez", "David Hernandez",
             "Susan Lopez"]
    assert ph.judge_name_column(faker).verdict == "placeholder"
    real = ["Marguerite Okonkwo", "Thaddeus Villanueva", "Priyanka Desrosiers", "Bartholomew Nakashima",
            "Ingrid Castellanos", "Oluwaseun Abernathy", "Esperanza Szymanski", "Lachlan Prendergast",
            "Siobhan Oyelaran", "Dmitri Fitzwilliam", "Anneliese Kowalczyk", "Kwabena Haverford"]
    assert ph.judge_name_column(real).verdict == "real"


def test_no_person_name_rules_on_code_or_generated_files():
    for path in ("src/app.py", "web/app.min.js", "README.md", "package-lock.json"):
        assert not [item for item in groups(path, 'author = "Marguerite Okonkwo"\nPatient: Thaddeus Villanueva\n')
                    if item["rule"] in {"person-name", "pii-record", "phi-record"}]


def test_dates_of_birth_and_mrns():
    today = date(2026, 12, 4)
    for value in ("2031-05-01", "1900-01-01", "01/01/1970"):
        assert ph.judge_dob(value, today).verdict == "placeholder", value
    assert ph.judge_dob("1971-08-14", today).verdict == "real"
    assert ph.judge_dob_column(["1985-02-03"] * 10, today).verdict == "placeholder"
    for value in ("123456", "999999", "000000", "MRN-TEST-1", "4471"):
        assert ph.judge_mrn(value).verdict == "placeholder", value
    assert ph.judge_mrn("70412836").verdict == "real"


# --- Path context ---------------------------------------------------------------------------------
def test_path_context_lowers_confidence_without_hiding():
    for path in ("tests/x.py", "fixtures/a.csv", "mocks/m.json", "examples/e.env", "samples/s.txt", "docs/d.md",
                 "demo/a.yaml", "seed/s.sql", "config.example", "app_test.go", "button.spec.ts"):
        assert ph.test_path(path), path
    assert ph.judge_secret("Vq8#zK2m!Lp9xR4t", "DB_PASSWORD", "samples/prod.env").verdict == "review"
    assert ph.judge_secret("pwd", "DB_PASSWORD", "samples/prod.env").verdict == "placeholder"


def test_regex_engine_stays_linear_on_hostile_lines():
    import time

    line = "a_" * 20000 + "password" + "=" + "x" * 50000
    started = time.monotonic()
    ph.assignments(line, "config")
    groups("hostile.env", line)
    assert time.monotonic() - started < 2


# --- Narrative clinical notes: a cued patient name next to health information is PHI -----------------
CTI_NOTE = ("<section><h2>Source note</h2><pre>Certification of Terminal Illness for Bertram Quill Vellacourt  Person completing "
            "certification: Hospice Medical Director  Brief narrative statement: 81-year-old patient admitted to hospice with "
            "a terminal diagnosis of COPD (J44.1). I certify that this patient, Bertram Quill Vellacourt, is terminally ill. "
            "Paul X Example, DO</pre></section>\n"
            "<section><pre>Certification of Terminal Illness for Odalys F Quistmore  Hospice terminal diagnosis: "
            "Alzheimer disease (G30.9). I certify that this patient, Odalys F Quistmore, is terminally ill.</pre></section>\n")


def test_patient_named_in_clinical_narrative_is_phi():
    found = [item for item in visible("reviewer/provider-review.html", CTI_NOTE) if item["rule"] == "phi-record"]
    assert len(found) == 1
    assert found[0]["category"] == "PHI" and found[0]["counts"]["rows"] == 2 and found[0]["verdict"] == "review"
    assert all("Vellacourt" not in example and "Quistmore" not in example for example in found[0]["examples"])


@pytest.mark.parametrize("path,text", [
    ("docs/guide.md", "Consult Regional Anesthesia in the Patient Receiving Antithrombotic Therapy for diagnosis guidance (I48.9).\n"),
    ("src/notes.py", "NOTE = 'I certify that this patient, John Q. Public, is terminally ill (G20.A1).'\n"),
    ("sql/load.sql", "/* AUTHOR: Sierra Byrd  DEPLOYED BY: Cameron Bennett */\nSELECT dx_code FROM diagnosis; -- I10.1\n"),
    ("docs/plan.md", "Certification for Benefit Period 1 documents the terminal diagnosis (G20.A1).\n"),
])
def test_narrative_rule_ignores_titles_placeholders_and_attribution(path, text):
    assert [item for item in visible(path, text) if item["category"] in {"PHI", "PII"}] == []


def test_patient_narrative_in_tests_is_hidden_not_dropped():
    found = [item for item in groups("tests/fixtures/cti_note.html", CTI_NOTE) if item["rule"] == "phi-record"]
    assert len(found) == 1 and found[0]["verdict"] == "placeholder"
