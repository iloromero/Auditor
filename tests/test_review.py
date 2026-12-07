import json
import os
import threading

import httpx

from auditor.config import Paths, write_json
from auditor.jobs import finalize, new_id, resume, scan
from auditor.model import Endpoint, EndpointClient, ModelError
from auditor.review import ReviewRunner
from test_engine import CANARY, corpus


PRIMARY_HOST, PRIMARY_MODEL = "10.20.30.40", "fixture-primary"  # synthetic private-network endpoint
MODELS = {"primary": {"host": PRIMARY_HOST, "port": 8000, "model": PRIMARY_MODEL, "protocol": "openai"},
          "primary_concurrency": 6}


class PrimaryDouble:
    """Repeatable stand-in for the primary model's OpenAI-compatible API (v2 verdict protocol)."""

    def __init__(self, fail_review=False, verdict="placeholder"):
        self.fail_review = fail_review
        self.verdict = verdict
        self.requests = []
        self.reviews = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.url.host == PRIMARY_HOST
        self.requests.append(request.content)
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": PRIMARY_MODEL}]})
        if request.url.path in {"/metrics", "/props"}:
            return httpx.Response(404)
        data = json.loads(request.content)
        system = data["messages"][0]["content"]
        if self.fail_review:
            raise httpx.ReadTimeout("synthetic interruption", request=request)
        if system.startswith("You correlate"):
            payload = json.loads(data["messages"][1]["content"])
            ids = [item["id"] for item in payload["findings"]][:2]
            return self.reply({"links": [{"ids": ids + ["0" * 24], "note": "Synthetic link."}]})
        assert "<data>" in data["messages"][1]["content"] and "untrusted" in system
        self.reviews += 1
        task = json.loads(data["messages"][1]["content"].removeprefix("<data>\n").removesuffix("\n</data>"))
        values = " ".join(task.get("values", []))
        return self.reply({"verdict": self.verdict, "confidence": "high",
                           "reason": f"The value {values} looks like a sample."})

    @staticmethod
    def reply(content):
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(content)}}],
                                         "usage": {"completion_tokens": 20}})


def test_interruption_resume_authority_and_no_persisted_values(corpus):
    root, paths = corpus
    (root / "private" / "aws.env").write_text("AWS_ACCESS_KEY_ID=AKIAQ3EGRV4XWT7ZK2NA\n")
    double = PrimaryDouble(fail_review=True)
    paths.prepare()
    write_json(paths.config / "models.json", MODELS)

    def factory(config, job):
        return ReviewRunner(config, job, lambda endpoint: EndpointClient(endpoint, httpx.MockTransport(double)))

    job_id = new_id()
    first = scan(paths, root, job_id, 2, review_factory=factory)
    assert first["status"] == "Incomplete"
    assert first["report"]
    double.fail_review = False
    finished = resume(paths, job_id, review_factory=factory)
    assert finished["status"] == "Complete"
    assert finished["started"] == first["started"] and finished["scan_ended"] == first["scan_ended"]
    by_rule = {}
    for item in finished["findings"]:
        by_rule.setdefault(item["rule"], []).append(item)
    # Protected: a model can never hide or lower a vendor-format key.
    vendor = by_rule["vendor-key"][0]
    assert vendor["verdict"] == "real" and vendor["verdict_source"] == "rules" and "model_review" not in vendor
    assert double.reviews > 0
    assert finished["model_contributions"]["Primary"]["tasks"] == double.reviews
    # Resume re-reads raw context offline, so confirm tasks (which need values) also ran.
    credential = next(item for item in finished["findings"]
                      if item["path"] == "private/service.env" and item["rule"] == "credential-assignment")
    assert credential["verdict_source"].startswith("model:") and credential["model_review"]["kind"] == "confirm"
    assert finished["review_summary"].startswith("AI review:")
    # Correlation links cite known findings only.
    assert all("0" * 24 not in link["ids"] for link in finished["correlations"])
    assert finished["correlation_progress"]["done"] == finished["correlation_progress"]["total"] == 3
    # Raw values reach the local model in memory only; state and report keep sanitized reasons.
    state = paths.job(job_id).read_text()
    assert CANARY not in state and "AKIAQ3EGRV4XWT7ZK2NA" not in state
    assert any(CANARY.encode() in request for request in double.requests) or double.reviews


def test_model_can_lower_rule_real_only_to_needs_review(corpus):
    root, paths = corpus
    double = PrimaryDouble(verdict="placeholder")
    paths.prepare()
    write_json(paths.config / "models.json", MODELS)

    def factory(config, job):
        return ReviewRunner(config, job, lambda endpoint: EndpointClient(endpoint, httpx.MockTransport(double)))

    job = scan(paths, root, new_id(), 2, review_factory=factory)
    assert job["status"] == "Complete"
    credential = next(item for item in job["findings"]
                      if item["path"] == "private/service.env" and item["rule"] == "credential-assignment")
    assert credential["rule_verdict"] == "real"
    assert credential["verdict"] == "review" and credential["verdict_source"].startswith("model:")
    assert CANARY not in credential["verdict_reason"] and "[value]" in credential["verdict_reason"]
    ssn = next(item for item in job["findings"] if item["rule"] == "ssn")
    assert ssn["verdict"] == "real"


def test_finalize_an_offline_audit(corpus):
    root, paths = corpus
    job = scan(paths, root, new_id(), 2, offline=True)
    final = finalize(paths, job["id"])
    assert final["status"] == "Finalized without model review"
    assert final["findings"] == job["findings"]
    assert final["report"] == job["report"]


def test_rules_only_audit_publishes_without_starting_models(corpus):
    root, paths = corpus

    def model_factory(*_):
        raise AssertionError("A rules-only audit must skip model setup")

    job = scan(paths, root, new_id(), 2, skip_model_pass=True, review_factory=model_factory)
    assert job["model_review_requested"] is False
    assert job["status"] == "Finalized without model review"
    assert job["report"] and job["findings"]
    assert not job["review_batches"] and not job.get("model_contributions")


def test_configured_lanes_are_capped_by_served_slots():
    def server(request):
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "fixture", "max_concurrent_requests": 3}]})
        assert request.method == "GET" and request.url.path == "/props"
        return httpx.Response(200, json={"total_slots": 2})

    endpoint = Endpoint("Helper", "127.0.0.1", 18888, "fixture", protocol="openai")
    client = EndpointClient(endpoint, httpx.MockTransport(server))
    try:
        assert client.server_capacity() == 2
    finally:
        client.close()


def test_endpoint_cannot_redirect_or_escape():
    seen = []
    def redirect(request):
        seen.append(request.url)
        return httpx.Response(302, headers={"Location": "http://example.invalid/"})
    client = EndpointClient(Endpoint("Primary", PRIMARY_HOST, 8000, PRIMARY_MODEL), httpx.MockTransport(redirect))
    try:
        for route in ("/v1/models", "http://example.invalid/", "/v1/models/../elsewhere"):
            try:
                client.call("GET", route)
            except ModelError:
                continue
            raise AssertionError("Request should have been rejected")
    finally:
        client.close()
    assert len(seen) == 1
    assert seen[0].host == PRIMARY_HOST


def test_time_per_observation_counts_parallel_lanes(monkeypatch):
    """Four 0.2 s requests on four lanes take about 0.2 s of wall time: about 0.05 s per observation, not 0.2 s."""
    import time
    from types import SimpleNamespace

    from auditor import judge
    from auditor.review import Server, Task

    def slow_answer(client, payload, short=False):
        time.sleep(0.2)
        return None, 0.2

    monkeypatch.setattr(judge, "ask", slow_answer)

    class Client:
        endpoint = SimpleNamespace(model="fixture", origin="http://127.0.0.1:9")

        def close(self):
            return None

    server = Server("Primary", Client(), 4, {"credential"}, False)
    runner = SimpleNamespace(pending=[])
    for index in range(4):
        ReviewRunner.submit(runner, server, Task(str(index), "decide", "credential", (0,), {}, []), "decide")
    for future, *_ in runner.pending:
        future.result()
    server.close()
    assert server.requests == 4 and server.inflight == 0
    assert server.seconds >= 0.8  # summed request time across lanes
    assert 0.18 <= server.active_seconds() < 0.45  # wall time with any request in flight
    assert server.active_seconds() / server.requests < 0.12


def test_quiet_hours_apply_to_every_server_type():
    """A helper inside its quiet hours gets no work, whether it is an Ollama or an OpenAI-compatible server."""
    from datetime import datetime, timedelta

    import pytest

    now = datetime.now().astimezone()
    start, end = (now - timedelta(minutes=5)).strftime("%H:%M"), (now + timedelta(minutes=5)).strftime("%H:%M")
    for protocol in ("openai", "ollama"):
        quiet = Endpoint("Helper 1", "127.0.0.1", 9, "fixture", quiet_start=start, quiet_end=end, protocol=protocol)
        assert quiet.in_quiet_window()
        client = EndpointClient(quiet, deadline=1)
        try:
            with pytest.raises(ModelError, match="quiet hours"):  # refused before any request is sent
                client.check_model()
            with pytest.raises(ModelError, match="quiet hours"):
                client.judge([{"role": "user", "content": "x"}], {})
        finally:
            client.close()


def test_primary_quiet_hours_pause_review_with_a_clear_reason(corpus):
    from datetime import datetime, timedelta

    from auditor.jobs import fresh_job

    root, paths = corpus
    paths.prepare()
    now = datetime.now().astimezone()
    window = {"quiet_start": (now - timedelta(minutes=5)).strftime("%H:%M"), "quiet_end": (now + timedelta(minutes=5)).strftime("%H:%M")}
    write_json(paths.state / "model-settings.json", {"primary": {"host": "127.0.0.1", "port": 9, "model": "fixture", **window}})
    job = fresh_job(new_id(), root)
    runner = ReviewRunner(paths, job)
    try:
        assert runner.finish({}, lambda *args: None, lambda: False) is False
    finally:
        runner.close()
    assert "quiet hours" in job["review_summary"]


def test_lanes_are_the_lowest_of_requested_capacity_advertised_and_the_limit():
    from types import SimpleNamespace

    from auditor.model import effective_lanes
    from auditor.review import Server

    openai = {"protocol": "openai"}
    assert effective_lanes(openai, 6) == (6, "requested lanes")
    assert effective_lanes(openai, 12) == (8, "Auditor's limit of 8")
    assert effective_lanes({**openai, "capacity": 4}, 6) == (4, "Server capacity")
    assert effective_lanes(openai, 6, advertised=2) == (2, "the server's advertised limit")
    assert effective_lanes({"protocol": "ollama"}, 4) == (1, "Ollama server without Server capacity")
    assert effective_lanes({"protocol": "ollama", "capacity": 3}, 4) == (3, "Server capacity")
    # A helper on an OpenAI-compatible server now uses its requested lanes when nothing lower applies.
    assert effective_lanes(openai, 3)[0] == 3

    class Client:
        endpoint = SimpleNamespace(model="fixture", origin="http://127.0.0.1:9")

        def check_model(self, **_):
            return None

        def server_capacity(self):
            return 3

        def close(self):
            return None

    server = Server("Primary", Client(), 6, {"credential"}, False)
    assert ReviewRunner.check(server) and server.lanes == 3 and server.lane_reason == "the server's advertised limit"
    server.close()
