"""Model qualification on a fresh installation: empty until run, run from the dashboard, stale results marked."""

import json

from fastapi.testclient import TestClient

from auditor import qualify, web
from auditor.jobs import locked
from auditor.judge import Verdict
from auditor.qualification_set import synthetic_items
from auditor.web import create_app
from test_engine import corpus  # noqa: F401 - pytest fixture
from test_web import ORIGIN, unlock

MODELS = {"primary": {"host": "10.1.2.3", "port": 8000, "model": "fixture-primary"},
          "helper1": {"host": "127.0.0.1", "port": 11435, "model": "fixture-helper", "protocol": "ollama", "enabled": True}}


def test_fresh_install_has_no_results_and_runs_qualification_from_settings(corpus, monkeypatch):
    root, paths = corpus
    paths.prepare()
    route = "/api/settings/qualification"
    launched = []
    monkeypatch.setattr(web, "launch_coordinator", lambda args, unit, **_: launched.append((args, unit)) or 0)
    with TestClient(create_app(paths, root), base_url="https://testserver") as client:
        headers = unlock(client)
        fresh = client.get(route).json()
        assert (fresh["available"], fresh["configured"], fresh["run"]) == (False, False, None)
        assert fresh["task_labels"]["personal"].startswith("PHI and PII")
        # No primary model yet: nothing to qualify.
        assert client.post(route + "/run", headers=ORIGIN).status_code == 403
        assert client.post(route + "/run", headers=headers).status_code == 422
        (paths.state / "model-settings.json").write_text(json.dumps(MODELS))
        assert client.get(route).json()["configured"] is True
        started = client.post(route + "/run", headers=headers)
        assert started.status_code == 202, started.text
        assert launched == [(["_qualify"], launched[0][1])] and launched[0][1].startswith("auditor-qualify-")
        assert client.get(route).json()["run"]["status"] == "running"
        assert client.post(route + "/run", headers=headers).status_code == 409  # already running
        # Results for a model the slot no longer runs are shown as not used.
        (paths.state / "qualification-run.json").unlink()
        (paths.state / "qualification-v2.json").write_text(json.dumps({
            "generated": "2026-12-05T10:00:00+00:00", "set_size": 256, "set_composition": {"synthetic/credential/real": 20},
            "models": {"Primary": {"model": "fixture-primary", "task_types": {"credential": {"items": 20, "qualified": True}}},
                       "Helper 1": {"model": "older-helper", "task_types": {"credential": {"items": 20, "qualified": True}}}}}))
        view = client.get(route).json()
        assert view["corpus_items"] == 0 and view["models"]["Primary"]["in_use"] is True
        assert view["models"]["Helper 1"]["in_use"] is False and view["models"]["Helper 1"]["current_model"] == "fixture-helper"
        # An audit holding the lock blocks a run.
        with locked(paths):
            assert client.post(route + "/run", headers=headers).status_code == 409


def test_background_run_builds_the_synthetic_set_and_measures_this_installation(corpus, monkeypatch):
    root, paths = corpus
    paths.prepare()
    # Disabled helpers must never receive qualification items, even if their address is saved.
    settings = {**MODELS, "helper2": {**MODELS["helper1"], "enabled": False, "port": 11436}}
    (paths.state / "model-settings.json").write_text(json.dumps(settings))
    # A previous result for a disabled slot is dropped.
    (paths.state / qualify.RESULT_FILE).write_text(json.dumps({"models": {"Helper 2": {"model": "gone", "task_types": {}}}}))

    class Client:
        def __init__(self, endpoint, deadline):
            assert endpoint.port != 11436
            self.endpoint = endpoint

        def check_model(self, **_):
            return None

        def close(self):
            return None

    def answer(client, task, short=False):  # a perfect model: real stays real, test data is hidden
        label = labels[task["id"]]
        return Verdict(verdict="real" if label == "real" else "placeholder", confidence="high", reason="fixture"), 0.01

    labels = {}
    original_build = qualify.run.__globals__["sample"]

    def remember(items, cap):
        labels.update({item["task"]["id"]: item["label"] for item in items})
        return original_build(items, cap)

    monkeypatch.setattr(qualify, "EndpointClient", Client)
    monkeypatch.setattr(qualify, "ask", answer)
    monkeypatch.setattr(qualify, "sample", remember)
    assert qualify.run_in_background(paths) == 0
    assert len(json.loads((paths.state / qualify.SET_FILE).read_text())) == len(synthetic_items())
    report = json.loads((paths.state / qualify.RESULT_FILE).read_text())
    assert set(report["models"]) == {"Primary", "Helper 1"} and report["corpus_items"] == 0
    primary = report["models"]["Primary"]["task_types"]
    assert all(primary[kind]["qualified"] for kind in ("credential", "email", "personal"))
    # Time per item accounts for parallel lanes: measured from wall time, alongside the time of one request.
    assert all("effective_seconds" in primary[kind] for kind in primary)
    assert report["models"]["Primary"]["effective_seconds_per_item"] is not None
    status = qualify.run_status(paths)
    assert status["status"] == "done" and status["done"] == status["total"] > 0
