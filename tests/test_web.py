from fastapi.testclient import TestClient

from auditor import cli
from auditor.jobs import locked, new_id, scan
from auditor.web import create_app
from test_engine import CANARY, corpus

ORIGIN = {"Origin": "https://testserver"}


def unlock(client) -> dict:
    """Passwordless unlock: returns headers carrying the dashboard origin and the session CSRF token."""
    session = client.post("/api/login", headers=ORIGIN)
    assert session.status_code == 200, session.text
    return {**ORIGIN, "X-Auditor-CSRF": session.json()["csrf"]}


def test_dashboard_is_passwordless_and_locks(corpus):
    root, paths = corpus
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        page = client.get("/").text
        assert "Auditor is locked" in page
        assert client.get("/api/audits").status_code == 401
        assert client.post("/api/login").status_code == 403  # the dashboard's own HTTPS origin is still required
        headers = unlock(client)
        assert client.get("/api/audits").status_code == 200
        assert client.get("/api/settings/lock").json() == {"idle_minutes": 10, "password_required": False, "https_url": None}
        assert client.put("/api/settings/lock", headers=ORIGIN, json={"idle_minutes": 5}).status_code == 403
        assert client.put("/api/settings/lock", headers=headers, json={"idle_minutes": 0}).status_code == 422
        assert client.put("/api/settings/lock", headers=headers, json={"idle_minutes": 5}).json()["idle_minutes"] == 5
        assert client.get("/api/settings/lock").json()["idle_minutes"] == 5
        assert client.post("/api/logout", headers=headers).json() == {"status": "Locked"}
        assert client.get("/api/audits").status_code == 401
        unlock(client)
        assert client.get("/api/audits").status_code == 200
    assert "set-password" not in cli.parser().format_help()


def test_optional_unlock_password(corpus, monkeypatch):
    root, paths = corpus
    monkeypatch.setenv("AUDITOR_HTTPS_URL", "https://auditor.example.test:8443/")
    route = "/api/settings/lock/password"
    with TestClient(create_app(paths, root), base_url="https://testserver") as client, \
            TestClient(create_app(paths, root), base_url="https://testserver") as other:
        headers = unlock(client)
        unlock(other)
        assert client.get("/api/settings/lock").json()["https_url"] == "https://auditor.example.test:8443/"
        assert client.put(route, headers=headers, json={"new_password": "short"}).status_code == 422
        saved = client.put(route, headers=headers, json={"new_password": "fixture unlock words"})
        assert saved.status_code == 200 and saved.json()["password_required"] is True
        stored = (paths.state / "unlock-password.json").read_text()
        assert "fixture unlock words" not in stored and "$argon2" in stored
        assert client.get("/api/settings/lock").json()["password_required"] is True
        assert client.get("/api/audits").status_code == 200  # the caller stays unlocked
        assert other.get("/api/audits").status_code == 200  # (a separate app instance keeps its own sessions)
        client.post("/api/logout", headers=headers)
        assert client.post("/api/login", headers=ORIGIN).status_code == 401
        assert client.post("/api/login", headers=ORIGIN, json={"password": "wrong words here"}).status_code == 401
        session = client.post("/api/login", headers=ORIGIN, json={"password": "fixture unlock words"})
        assert session.status_code == 200
        headers = {**ORIGIN, "X-Auditor-CSRF": session.json()["csrf"]}
        # Changing or removing it needs the current password.
        assert client.put(route, headers=headers, json={"new_password": None}).status_code == 401
        removed = client.put(route, headers=headers, json={"current_password": "fixture unlock words", "new_password": None})
        assert removed.json() == {"password_required": False, "message": "Password removed. Unlock needs no password."}
        client.post("/api/logout", headers=headers)
        unlock(client)
        # Repeated wrong passwords are throttled.
        client.put(route, headers={**ORIGIN, "X-Auditor-CSRF": client.get("/api/session").json()["csrf"]},
                   json={"new_password": "fixture unlock words"})
        codes = [client.post("/api/login", headers=ORIGIN, json={"password": f"wrong {index} words"}).status_code
                 for index in range(4)]
        assert codes == [401, 401, 401, 429]  # 6 failures per address in 5 minutes, counting the 3 above
        assert client.post("/api/login", headers=ORIGIN, json={"password": "fixture unlock words"}).status_code == 429
    assert "clear-password" in cli.parser().format_help()
    from auditor.unlock import clear, required
    assert required(paths) and clear(paths) and not required(paths)


def test_dashboard_auth_and_download(corpus):
    root, paths = corpus
    (root / "records.sql").write_text(
        "INSERT INTO patients (mrn, diagnosis) VALUES (NULL, NULL), ('FIXTURE-SQL-ID', 'Synthetic diagnosis');\n",
        encoding="utf-8",
    )
    app = create_app(paths, root)
    with TestClient(app, base_url="https://testserver") as client:
        assert "Auditor is locked" in client.get("/").text
        assert client.get("/api/audits").status_code == 401
        assert client.post("/api/login").status_code == 403
        origin = {"Origin": "https://testserver"}
        response = client.post("/api/login", headers=origin)
        assert response.status_code == 200, response.text
        for flag in ("Secure", "HttpOnly", "SameSite=strict"):
            assert flag in response.headers["set-cookie"]
        credentials = {**origin, "X-Auditor-CSRF": response.json()["csrf"]}
        assert client.post("/api/audits/preview", headers=origin).status_code == 403
        preview = client.post("/api/audits/preview", headers=credentials).json()
        assert preview["count"] >= 10 and preview["folders"] == 5
        job = scan(paths, root, new_id(), 2, offline=True)
        url = f"/api/audits/{job['id']}"
        scope = client.get(url).json()
        assert (scope["total_files"], scope["total_folders"]) == (preview["count"], preview["folders"])
        integrity = next(step for step in scope["rule_step_details"] if step["name"] == "Source integrity check")
        assert integrity["started"] and integrity["duration_seconds"] >= 0 and integrity["timing_basis"] == "measured"
        for suffix in ("", "/findings?category=Secrets", "/coverage"):
            response = client.get(url + suffix)
            assert response.is_success, response.text
            assert CANARY not in response.text
        secret_findings = client.get(url + "/findings?category=Secrets").json()
        assert secret_findings["total"] > 0
        record = next(item for item in secret_findings["items"]
                      if item["path"] == "private/service.env" and item["rule"] == "credential-assignment")
        original_url = url + "/findings/" + record["id"] + "/original"
        assert client.post(original_url, headers=origin).status_code == 403
        original = client.post(original_url, headers=credentials)
        assert original.is_success, original.text
        assert original.headers["cache-control"] == "no-store"
        assert original.json()["items"][0]["value"] == CANARY
        assert CANARY in original.json()["items"][0]["excerpt"]
        assert CANARY not in paths.job(job["id"]).read_text()
        hidden = client.get(url + "/findings?verdict=hidden").json()["items"]
        assert all(item["verdict"] in {"placeholder", "not_sensitive"} for item in hidden)
        assert client.get(url).json()["hidden_count"] == len([item for item in job["findings"]
                                                              if item["verdict"] in {"placeholder", "not_sensitive"}])
        for path, value in (("test.sqlite", "MRN-SYNTHETIC"), ("records.sql", "FIXTURE-SQL-ID")):
            finding = next(item for item in job["findings"] if item["path"] == path and item["rule"] == "mrn")
            checked = client.post(f"{url}/findings/{finding['id']}/original", headers=credentials)
            assert checked.is_success
            assert CANARY not in checked.text
            sample = checked.json()["items"][0]
            assert sample["value"] == value and sample["column"]
            assert value not in paths.job(job["id"]).read_text()
        (root / "private" / "service.env").write_text("api_key=DifferentFixtureValue-836")
        replaced = client.post(original_url, headers=credentials)
        assert CANARY not in replaced.text
        assert client.get(url + "/report").content.startswith(b"PK")
        assert client.get("/dashboard.js").status_code == 200
        assert "no-store" in client.get("/").headers["cache-control"]
        assert client.post("/api/logout", headers=credentials).status_code == 200
        assert client.get(url + "/report").status_code == 401
        assert client.post(original_url, headers=credentials).status_code == 401


def test_model_settings_are_authenticated_and_saved(corpus):
    root, paths = corpus
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        route = "/api/settings/models"
        assert client.get(route).status_code == 401
        headers = unlock(client)
        values = client.get(route).json()
        # A fresh installation has no model servers: every slot is empty, so audits run rules only.
        assert all(values[slot]["host"] == "" and values[slot]["model"] == "" for slot in ("primary", "helper1", "helper2"))
        values["primary"].update(host="10.1.2.3", port=8000, model="fixture-primary")
        values["helper1"].update(host="127.0.0.1", port=11435, model="fixture-helper", protocol="ollama", lanes=2,
                                 capacity=2, enabled=True, quiet_start="23:00", quiet_end="01:00")
        values["helper2"].update(host="172.16.5.6", port=8080, model="fixture-small", key_file="helper2.key")
        assert client.put(route, headers=ORIGIN, json=values).status_code == 403
        assert client.put(route, headers=headers, json=values).json() == values
        assert client.get(route).json() == values
        values["helper1"]["lanes"] = 3
        assert client.put(route, headers=headers, json=values).status_code == 422
        values["helper1"]["lanes"] = 2
        for bad in ({"host": "example.org"}, {"host": "8.8.8.8"}, {"key_file": "../secrets"}, {"model": ""},
                    {"quiet_start": "23:00", "quiet_end": ""}):
            response = client.put(route, headers=headers, json={**values, "helper2": {**values["helper2"], **bad}})
            assert response.status_code == 422, bad
        assert client.get(route).json()["helper2"]["host"] == "172.16.5.6"


def test_detection_settings_apply_to_the_offline_worker(corpus):
    root, paths = corpus
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        route = "/api/settings/tools"
        assert client.get(route).status_code == 401
        origin = {"Origin": "https://testserver"}
        session = client.post("/api/login", headers=origin).json()
        headers = {**origin, "X-Auditor-CSRF": session["csrf"]}
        values = client.get(route).json()
        assert values["presidio_score"] == 0.7 and values["detect_secrets_entropy"] == 4.5
        assert client.put(route, headers=origin, json=values).status_code == 403
        assert client.put(route, headers=headers, json={**values, "presidio_score": 1.1}).status_code == 422
        values.update(gitleaks_enabled=False, detect_secrets_enabled=False, presidio_enabled=False,
                      osv_enabled=False, builtin_confidence="high")
        assert client.put(route, headers=headers, json=values).json() == values
        job = scan(paths, root, new_id(), 2, offline=True)
        assert job["tool_settings"] == values
        assert job["findings"] and all(item["confidence"] == "high" for item in job["findings"])
        assert set(job["scan_windows"]).isdisjoint({"gitleaks", "detect-secrets", "presidio", "osv"})


def test_model_discovery_requires_operator_and_does_not_change_settings(corpus, monkeypatch):
    root, paths = corpus
    candidate = {"host": "127.0.0.1", "port": 18888, "protocol": "ollama",
                 "model": "fixture:latest", "capacity": 2}
    monkeypatch.setattr("auditor.web.discover_local_models", lambda endpoints, unit: [candidate])
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        route = "/api/settings/models/discover"
        origin = {"Origin": "https://testserver"}
        assert client.post(route, headers=origin).status_code == 401
        session = client.post("/api/login", headers=origin).json()
        headers = {**origin, "X-Auditor-CSRF": session["csrf"]}
        assert client.post(route, headers=origin).status_code == 403
        assert client.post(route, headers=headers).json() == {"items": [candidate]}
        assert not (paths.state / "model-settings.json").exists()


def test_reset_requires_confirmation_and_refuses_an_active_audit(corpus):
    root, paths = corpus
    paths.prepare()
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        origin = {"Origin": "https://testserver"}
        session = client.post("/api/login", headers=origin).json()
        headers = {**origin, "X-Auditor-CSRF": session["csrf"]}
        assert client.delete("/api/audits", headers=headers).status_code == 403
        with locked(paths):
            response = client.delete("/api/audits", headers={**headers, "X-Auditor-Confirm": "DELETE"})
            assert response.status_code == 409
            assert (root / "private" / "service.env").is_file()


def test_false_positive_rules_verdict_override_and_comparison(corpus):
    root, paths = corpus
    first = scan(paths, root, new_id(), 2, offline=True)
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        origin = {"Origin": "https://testserver"}
        session = client.post("/api/login", headers=origin).json()
        headers = {**origin, "X-Auditor-CSRF": session["csrf"]}
        url = f"/api/audits/{first['id']}"
        credential = next(item for item in first["findings"]
                          if item["path"] == "private/service.env" and item["rule"] == "credential-assignment")
        route = f"{url}/findings/{credential['id']}/suppress"
        body = {"reason": "Synthetic test fixture value", "verdict": "placeholder", "scope": "value"}
        assert client.post(route, headers=origin, json=body).status_code == 403
        rule = client.post(route, headers=headers, json=body).json()
        assert rule["rule"] == "credential-assignment" and rule["values"] >= 1
        hidden = client.get(url + "/findings?verdict=hidden").json()["items"]
        suppressed = next(item for item in hidden if item["id"] == credential["id"])
        assert suppressed["verdict_source"] == "operator" and "Synthetic test fixture value" in suppressed["verdict_reason"]
        vendor = {"reason": "x" * 5}
        listed = client.get("/api/settings/suppressions").json()["items"]
        assert [item["id"] for item in listed] == [rule["id"]]
        # Operator override in this audit only.
        ssn = next(item for item in first["findings"] if item["rule"] == "ssn")
        override = client.post(f"{url}/findings/{ssn['id']}/verdict", headers=headers,
                               json={"verdict": "placeholder", "reason": "Known synthetic identity"})
        assert override.status_code == 200
        assert client.get(url).json()["verdict_counts"]["placeholder"] >= 2
        assert client.get("/api/settings/qualification").json()["available"] in {True, False}
        del vendor
    # The stored rule applies to the next audit, and the comparison reports the change.
    second = scan(paths, root, new_id(), 2, offline=True)
    again = next(item for item in second["findings"] if item["id"] == credential["id"])
    assert again["verdict"] == "placeholder" and again["verdict_source"] == "operator"
    assert second["comparison"]["previous_id"] == first["id"]
    assert ssn["id"] in second["comparison"]["new_ids"]  # overridden only in the first audit
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        session = client.post("/api/login", headers=origin).json()
        headers = {**origin, "X-Auditor-CSRF": session["csrf"]}
        assert client.delete(f"/api/settings/suppressions/{rule['id']}", headers=headers).status_code == 200
        assert client.get("/api/settings/suppressions").json()["items"] == []


def test_damaged_lock_requires_local_recovery(corpus):
    root, paths = corpus
    paths.prepare()
    lock = paths.state / "unlock-password.json"
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        for damaged in ("{", "null", "{}", '{"argon2": "invalid"}'):
            lock.write_text(damaged)
            assert client.get("/api/settings/lock").json()["password_required"]
            assert client.post("/api/login", headers=ORIGIN).status_code == 401
        lock.unlink()
        unlock(client)
