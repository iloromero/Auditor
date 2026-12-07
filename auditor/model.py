"""Sanitized model protocol and the endpoint-restricted HTTP client."""

from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .config import JOB_ID, OPERATOR_CONFIG, Paths, read_json

# Three model slots. Names are neutral; each slot's server, model and protocol come from the operator's settings.
PRIMARY, HELPER1, HELPER2 = "Primary", "Helper 1", "Helper 2"
SLOTS = {PRIMARY: "primary", HELPER1: "helper1", HELPER2: "helper2"}
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
KEY_DIRECTORY = OPERATOR_CONFIG / "keys"
KEY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
SKILL_VERSION = "1.0"
ALLOWED_ROUTES = {
    ("GET", "/v1/models"), ("GET", "/metrics"), ("GET", "/api/ps"),
    ("GET", "/props"), ("GET", "/api/version"),
    ("POST", "/v1/chat/completions"), ("POST", "/api/chat"),
}
ASSESSMENTS = {
    "likely_test": "Likely test data based on the sanitized evidence.",
    "likely_real": "The sanitized evidence resembles operational data.",
    "phi_context": "The observations suggest health context.",
    "shared_credential": "Matching credential references suggest reuse across locations.",
    "exposure": "The observations suggest a potentially exposed sensitive copy.",
    "review_needed": "An operator should review this combination of observations.",
}
RULES = {
    "ssn", "payment-card", "iban", "aba-routing", "medicare-mbi", "identifier-field", "email-address",
    "phone-number", "private-key", "aws-access-key", "jwt", "credential-url", "vendor-token",
    "credential-assignment", "default-credential", "debug-enabled", "tls-verification-disabled",
    "possible-web-shell", "healthcare-format", "sensitive-export-column", "credential-file", "web-git",
    "web-backup", "web-coverage-gap", "recent-upload-script", "world-readable", "export-like-name",
    "detect-secrets", "gitleaks", "presidio-person", "presidio-email_address", "presidio-phone_number",
    "osv-dependency",
}
VALIDATORS = {"observed", "invalid structure", "known example", "structurally valid", "checksum valid"}
KINDS = {"Text", "CSV", "TSV", "Healthcare record", "Git history", "Office XML", "SQLite", "PDF",
         "DICOM", "SQL dump", "Archive", "Image OCR", "Filesystem", "Email", "Spreadsheet"}
PREFIX = (
    "You review defensive data-audit evidence. Inputs are typed and contain no raw file text. "
    "Never remove a deterministic finding. Use the observations already supplied. Call a tool only when necessary, at most once. "
    "Assess operational data, test data, health context, reuse, and exposure. Cite only evidence IDs in this request. "
    "Use no prose. Return a JSON object with an actions array. Each action is "
    '{"action":"assessment" or "finding","evidence_ids":["..."],"reason":"likely_test" or '
    '"likely_real" or "phi_context" or "shared_credential" or "exposure" or "review_needed",'
    '"category":"PHI" or "PII" or "Secrets" or "Security" or null,'
    '"severity":"critical" or "high" or "medium" or "low" or null}. '
    'Use null category and severity for assessments. Return {"actions":[]} when no action is warranted.'
)


class ModelError(Exception):
    pass


class ReviewAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["assessment", "finding"]
    evidence_ids: list[str] = Field(min_length=1, max_length=12)
    reason: Literal["likely_test", "likely_real", "phi_context", "shared_credential", "exposure", "review_needed"]
    category: Literal["PHI", "PII", "Secrets", "Security"] | None = None
    severity: Literal["critical", "high", "medium", "low"] | None = None


class ReviewResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actions: list[ReviewAction] = Field(max_length=80)


@dataclass(frozen=True)
class Endpoint:
    name: str
    host: str
    port: int
    model: str
    key_file: Path | None = None
    quiet_start: str = ""
    quiet_end: str = ""
    protocol: str | None = None

    @property
    def is_ollama(self) -> bool:
        return self.protocol == "ollama"

    def __post_init__(self):
        try:
            address = ipaddress.ip_address(self.host)
        except ValueError:
            raise ModelError("Model address must be a literal local IP") from None
        if address.version != 4 or not (address.is_loopback or any(address in net for net in PRIVATE_NETWORKS)):
            raise ModelError("Model address must be loopback or on a private network (10.x, 172.16-31.x, 192.168.x)")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ModelError("Model port is invalid")
        if self.protocol not in {None, "openai", "ollama"}:
            raise ModelError("Unsupported model server protocol")
        if not re.fullmatch(r"[-A-Za-z0-9._:/]{1,100}", self.model):
            raise ModelError("Model ID is invalid")
        if bool(self.quiet_start) != bool(self.quiet_end):
            raise ModelError("Set both quiet-hour times, or neither")
        for value in (self.quiet_start, self.quiet_end):
            if value and not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", value):
                raise ModelError("Quiet hours must be in HH:MM format")

    @property
    def origin(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def serving_address(self) -> tuple[str, int]:
        return (self.host, self.port)

    def in_quiet_window(self) -> bool:
        """Quiet hours (local time of this computer) keep a shared server free for other work."""
        if not self.quiet_start:
            return False
        clock = datetime.now().astimezone().strftime("%H:%M")
        if self.quiet_start > self.quiet_end:
            return clock >= self.quiet_start or clock < self.quiet_end
        return self.quiet_start <= clock < self.quiet_end


def as_dict(data) -> dict:
    return data if isinstance(data, dict) else {}


def model_configuration(paths: Paths) -> dict:
    data = as_dict(read_json(paths.config / "models.json", {}))
    overrides = as_dict(read_json(paths.state / "model-settings.json", {}))
    return {**data, **overrides}


def key_path(name) -> Path | None:
    """A bearer-token file for an endpoint, chosen by name from ~/.config/auditor/keys only."""
    if not name:
        return None
    if not isinstance(name, str) or not KEY_NAME.match(name):
        raise ModelError("Key file must be a file name in ~/.config/auditor/keys")
    return KEY_DIRECTORY / name


def slot_endpoint(name: str, data: dict) -> Endpoint | None:
    """The endpoint configured for a slot, or None when the slot has no address or model yet."""
    if not isinstance(data, dict) or not data.get("host") or not data.get("model"):
        return None
    return Endpoint(name, data["host"], data.get("port", 8000), data["model"], key_file=key_path(data.get("key_file")),
                    quiet_start=data.get("quiet_start") or "", quiet_end=data.get("quiet_end") or "",
                    protocol=data.get("protocol") or "openai")


def lane_limit(data: dict, *, fallback: int = 1) -> int:
    value = data.get("capacity")
    if value is None:
        return fallback
    if type(value) is not int or not 1 <= value <= 64:
        raise ModelError("Configured endpoint capacity must be from 1 to 64")
    return value


MAX_LANES = 8  # Auditor never sends more requests than this to one server at once


def effective_lanes(data: dict, requested, advertised: int | None = None) -> tuple[int, str]:
    """Lanes a slot gets: the lowest of Requested lanes, Server capacity, the server's advertised limit and MAX_LANES.

    An Ollama server advertises no limit, so it gets one lane unless Server capacity says it can take more.
    Returns (lanes, what limited them).
    """
    requested = requested if type(requested) is int and requested >= 1 else 1
    capacity = data.get("capacity") if type(data.get("capacity")) is int and 1 <= data["capacity"] <= 64 else None
    if (data.get("protocol") or "openai") == "ollama" and capacity is None:
        return 1, "Ollama server without Server capacity"
    limits = [(requested, "requested lanes"), (MAX_LANES, f"Auditor's limit of {MAX_LANES}")]
    if capacity is not None:
        limits.append((capacity, "Server capacity"))
    if advertised:
        limits.append((advertised, "the server's advertised limit"))
    lanes = min(limit for limit, _ in limits)
    reason = next(why for limit, why in limits if limit == lanes)
    return lanes, reason


def advertised_lanes(payload: dict, model: str | None = None) -> int | None:
    fields = ("total_slots", "num_slots", "max_concurrent_requests", "max_num_seqs", "num_parallel")
    model_data = payload.get("data")
    candidates = [payload]
    if isinstance(model_data, list):
        candidates.extend(item for item in model_data if isinstance(item, dict) and item.get("id") == model)
    numbers = [item[field] for item in candidates for field in fields
               if type(item.get(field)) is int and item[field] > 0]
    return min(64, min(numbers)) if numbers else None


def configured(paths: Paths) -> tuple[Endpoint, int, int, dict]:
    data = model_configuration(paths)
    defaults = as_dict(read_json(paths.reference / "model-tuning.json", {}))
    endpoint = slot_endpoint(PRIMARY, data.get("primary", {}))
    if endpoint is None:
        raise ModelError("No primary model is configured (Settings → Models)")
    lanes = data.get("primary_concurrency", defaults.get("primary_concurrency", 1))
    batch = data.get("batch_size", defaults.get("batch_size", 8))
    if type(lanes) is not int or not 1 <= lanes <= 64 or type(batch) is not int or not 1 <= batch <= 500:
        raise ModelError("Model concurrency or batch size is invalid")
    return endpoint, lanes, batch, data


def helper_endpoints(configuration: dict) -> list[Endpoint]:
    """Configured helper endpoints; a helper slot with no address or model is left out."""
    endpoints = (slot_endpoint(name, configuration.get(SLOTS[name], {})) for name in (HELPER1, HELPER2))
    return [endpoint for endpoint in endpoints if endpoint is not None]


class EndpointClient:
    """Construct requests only from fixed verbs and paths on one configured origin."""

    def __init__(self, endpoint: Endpoint, transport=None, *, deadline: float = 35.0):
        self.endpoint = endpoint
        self.deadline = deadline
        self.wait_seconds = 0.0
        self.latencies: list[float] = []
        self.tokens = 0
        self.stats_lock = threading.Lock()
        headers = {}
        if endpoint.key_file:
            try:
                key = endpoint.key_file.read_text(encoding="utf-8").strip()
            except OSError:
                raise ModelError("Endpoint credential is unavailable") from None
            if not re.fullmatch(r"[!-~]{1,1024}", key):
                raise ModelError("Endpoint credential could not be used")
            headers["Authorization"] = "Bearer " + key
        self.client = httpx.Client(
            trust_env=False, follow_redirects=False, transport=transport, headers=headers,
            timeout=httpx.Timeout(deadline, connect=min(3.0, deadline),
                                  write=min(5.0, deadline), pool=min(5.0, deadline)),
            limits=httpx.Limits(max_connections=64, max_keepalive_connections=16),
        )

    def close(self):
        self.client.close()

    def call(self, verb: str, route: str, body: dict | None = None, retries: int = 1) -> bytes:
        if (verb, route) not in ALLOWED_ROUTES:
            raise ModelError("Request is outside the endpoint allowlist")
        limit = 2 * 1024**2
        for attempt in range(retries + 1):
            try:
                started = time.monotonic()
                with self.client.stream(verb, self.endpoint.origin + route, json=body) as response:
                    response.raise_for_status()
                    data = bytearray()
                    for chunk in response.iter_bytes():
                        data.extend(chunk)
                        if len(data) > limit or time.monotonic() - started > self.deadline:
                            raise ModelError("Endpoint response exceeded its limits")
                if verb == "POST":
                    with self.stats_lock:
                        self.latencies.append(time.monotonic() - started)
                return bytes(data)
            except httpx.HTTPStatusError as error:
                if error.response.status_code not in (408, 429, 500, 502, 503, 504):
                    raise ModelError("Endpoint rejected the request") from None
            except httpx.HTTPError:
                pass
            if attempt < retries:
                time.sleep(0.35 * (2**attempt))
        raise ModelError("Endpoint unavailable or timed out")

    def json(self, verb: str, route: str, body: dict | None = None, retries: int = 1) -> dict:
        try:
            value = json.loads(self.call(verb, route, body, retries))
            if not isinstance(value, dict):
                raise ValueError
            return value
        except (ValueError, RecursionError, UnicodeError):
            raise ModelError("Endpoint returned invalid JSON") from None

    def server_capacity(self, catalog: dict | None = None) -> int | None:
        reported = []
        if catalog is None:
            try:
                catalog = self.json("GET", "/v1/models", retries=0)
            except ModelError:
                catalog = {}
        if capacity := advertised_lanes(catalog, self.endpoint.model):
            reported.append(capacity)
        if not self.endpoint.is_ollama:
            try:
                if capacity := advertised_lanes(self.json("GET", "/props", retries=0), self.endpoint.model):
                    reported.append(capacity)
            except ModelError:
                pass
        return min(reported) if reported else None

    def check_model(self, *, allow_cold_ollama: bool = False):
        if self.endpoint.in_quiet_window():
            raise ModelError(f"{self.endpoint.name} is within its quiet hours")
        response = self.json("GET", "/v1/models")
        values = response.get("data")
        if not isinstance(values, list) or not any(isinstance(item, dict) and item.get("id") == self.endpoint.model for item in values):
            raise ModelError("Configured model ID is not served")
        if self.endpoint.is_ollama:
            loaded = self.json("GET", "/api/ps").get("models", [])
            if allow_cold_ollama and loaded == []:
                return
            if not any(isinstance(item, dict) and item.get("name") == self.endpoint.model
                       and item.get("size") and item.get("size") == item.get("size_vram") for item in loaded):
                raise ModelError("Model is not fully loaded into GPU memory")

    def screen(self, messages: list[dict], schema: dict) -> str:
        # Quiet hours apply to every helper, whatever its server type.
        if self.endpoint.in_quiet_window():
            raise ModelError(f"{self.endpoint.name} is within its quiet hours")
        if self.endpoint.is_ollama:
            data = self.json("POST", "/api/chat", {
                "model": self.endpoint.model, "messages": messages, "think": False,
                "stream": False, "format": schema,
                "options": {"temperature": 0, "num_predict": 128},
            }, retries=0)
            message = data.get("message")
        else:
            data = self.json("POST", "/v1/chat/completions", {
                "model": self.endpoint.model, "messages": messages, "temperature": 0, "max_tokens": 128,
                "chat_template_kwargs": {"thinking": False, "enable_thinking": False},
                "response_format": {"type": "json_schema", "json_schema": {
                    "name": "auditor_screen", "schema": schema, "strict": True,
                }},
            }, retries=0)
            choices = data.get("choices")
            message = choices[0].get("message") if isinstance(choices, list) and choices and isinstance(choices[0], dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or len(content) > 4096:
            raise ModelError("Helper response was missing JSON")
        return content

    OLLAMA_CONTEXT = 32768  # One fixed context for a whole audit, so an Ollama server loads the model once.

    def judge(self, messages: list[dict], schema: dict, *, max_tokens: int = 160) -> str:
        """Structured judgment for v2 model review. Raw content is never logged or persisted."""
        if self.endpoint.in_quiet_window():
            raise ModelError(f"{self.endpoint.name} is within its quiet hours")
        if self.endpoint.is_ollama:
            data = self.json("POST", "/api/chat", {
                "model": self.endpoint.model, "messages": messages, "think": False, "stream": False, "format": schema,
                "options": {"temperature": 0, "num_predict": max_tokens, "num_ctx": self.OLLAMA_CONTEXT},
            }, retries=0)
            message = data.get("message")
            if isinstance(data.get("eval_count"), int):
                with self.stats_lock:
                    self.tokens += data["eval_count"]
        else:
            body = {"model": self.endpoint.model, "messages": messages, "temperature": 0, "max_tokens": max_tokens,
                    "chat_template_kwargs": {"thinking": False, "enable_thinking": False},
                    "response_format": {"type": "json_schema", "json_schema": {
                        "name": "auditor_verdict", "schema": schema, "strict": True}}}
            data = self.json("POST", "/v1/chat/completions", body, retries=0)
            choices = data.get("choices")
            message = choices[0].get("message") if isinstance(choices, list) and choices and isinstance(choices[0], dict) else None
            usage = data.get("usage")
            if isinstance(usage, dict) and type(usage.get("completion_tokens")) is int:
                with self.stats_lock:
                    self.tokens += usage["completion_tokens"]
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or len(content) > 8192:
            raise ModelError("Model response was missing JSON")
        return content

    def metrics(self) -> tuple[int, int] | None:
        if self.endpoint.name != PRIMARY or self.endpoint.is_ollama:
            return None
        try:
            text = self.call("GET", "/metrics", retries=0).decode("ascii", "ignore")
        except ModelError:
            return None
        totals = [0, 0]
        found = set()
        for line in text.splitlines():
            for index, name in enumerate(("running", "waiting")):
                match = re.match(r"^vllm:num_requests_" + name + r'(?:\{[^}]*\})?\s+([0-9.]+)(?:\s|$)', line)
                if match:
                    try:
                        totals[index] += int(float(match[1]))
                        found.add(index)
                    except (ValueError, OverflowError):
                        continue
        return tuple(totals) if len(found) == 2 else None

    def back_off(self, canceled: threading.Event):
        start = time.monotonic()
        try:
            for _ in range(8):
                gauge = self.metrics()
                if gauge is None or gauge[1] == 0:
                    return
                if canceled.wait(0.5):
                    raise ModelError("Review canceled")
            raise ModelError("Primary model request queue remained busy")
        finally:
            with self.stats_lock:
                self.wait_seconds += time.monotonic() - start

    def chat(self, messages: list[dict], tools: list[dict], max_tokens: int = 512) -> dict:
        if self.endpoint.in_quiet_window():
            raise ModelError(f"{self.endpoint.name} is within its quiet hours")
        body = {"model": self.endpoint.model, "messages": messages, "temperature": 0, "max_tokens": max_tokens}
        if not self.endpoint.is_ollama:
            body["chat_template_kwargs"] = {"thinking": False, "enable_thinking": False}
        if tools:
            body.update({"tools": tools, "tool_choice": "auto"})
        else:
            body["response_format"] = {"type": "json_object"}
        data = self.json("POST", "/v1/chat/completions", body, retries=0)
        try:
            message = data["choices"][0]["message"]
            if not isinstance(message, dict):
                raise TypeError
            usage = data.get("usage")
            if isinstance(usage, dict) and type(usage.get("completion_tokens")) is int:
                with self.stats_lock:
                    self.tokens += max(0, usage["completion_tokens"])
            return message
        except (KeyError, IndexError, TypeError):
            raise ModelError("Chat response was missing a message") from None

    def preflight(self) -> tuple[int, int] | None:
        self.check_model()
        metrics = self.metrics()
        available = [tool("get_evidence", "Return a synthetic preflight observation.", "evidence_id")]
        messages = [{"role": "system", "content": "Call get_evidence now using evidence_id preflight. A tool call is required."},
                    {"role": "user", "content": "Fetch the synthetic preflight evidence. Call the get_evidence tool."}]
        response = self.chat(messages, available, 512)
        calls = response.get("tool_calls")
        if not isinstance(calls, list) or not calls or not any(
            isinstance(call, dict) and isinstance(call.get("function"), dict)
            and call["function"].get("name") == "get_evidence"
            and tool_argument(call["function"], "evidence_id") == "preflight" for call in calls
        ):
            raise ModelError("Native tool-call preflight failed")
        return metrics


def tool(name: str, description: str, argument: str) -> dict:
    return {"type": "function", "function": {"name": name, "description": description,
            "parameters": {"type": "object", "properties": {argument: {"type": "string"}},
                           "required": [argument], "additionalProperties": False}}}


TOOLS = [
    tool("get_evidence", "Fetch an observation by its evidence ID.", "evidence_id"),
    tool("list_related", "Find observations with the requested value correlation reference.", "ref"),
    tool("validate_identifier", "Return a deterministic validator result by evidence ID.", "evidence_id"),
    tool("lookup_advisories", "Show the offline advisory status of an offered dependency observation.", "evidence_id"),
    tool("explain_rule", "Check an Auditor rule's name and version.", "rule_id"),
]
ARGUMENTS = {item["function"]["name"]: item["function"]["parameters"]["required"][0] for item in TOOLS}


def tool_argument(function: dict, argument: str) -> str:
    incoming = function.get("arguments")
    try:
        if isinstance(incoming, str) and len(incoming) <= 4096:
            incoming = json.loads(incoming)
        if not isinstance(incoming, dict) or incoming.keys() != {argument}:
            return ""
        value = incoming[argument]
        return value if isinstance(value, str) and len(value) <= 100 else ""
    except (ValueError, RecursionError):
        return ""


def model_observation(item: dict) -> dict:
    # Only IDs, allowlisted labels, booleans and counts are allowed into outbound model requests.
    for identity in (item["id"], item["file_id"], item.get("reference") or item["id"]):
        if not JOB_ID.fullmatch(identity):
            raise ModelError("Evidence ID is not safe for review")
    raw_validator = item["evidence"].partition("; ")[2].removesuffix(">")
    return {
        "id": item["id"], "file_id": item["file_id"],
        "kind": item["kind"] if item["kind"] in KINDS else "Other",
        "rule": item["rule"] if item["rule"] in RULES else "other",
        "category": item["category"] if item["category"] in ("PHI", "PII", "Secrets", "Security") else "Other",
        "severity": item["severity"] if item["severity"] in ("critical", "high", "medium", "low") else "low",
        "confidence": item["confidence"] if item["confidence"] in ("high", "medium", "low") else "low",
        "test_signal": bool(item["likely_test"]), "reference": item.get("reference"),
        "validator": raw_validator if raw_validator in VALIDATORS else "observed",
        "records": max(0, int(item.get("records", 0))),
    }


def registry(name: str, value: str, evidence: dict[str, dict]) -> dict:
    if name == "get_evidence":
        return {"observation": evidence.get(value)}
    if name == "list_related":
        return {"evidence_ids": [item["id"] for item in evidence.values() if item["reference"] == value][:50]}
    if name == "validate_identifier":
        item = evidence.get(value)
        return {"validator": item["validator"] if item else "unavailable"}
    if name == "lookup_advisories":
        item = evidence.get(value)
        return {"advisory_match": bool(item and item["rule"] == "osv-dependency")}
    if name == "explain_rule":
        return {"rule": value if value in RULES else None, "version": SKILL_VERSION}
    return {"error": "unknown tool"}


def review(client: EndpointClient, observations: list[dict], phase: str, canceled: threading.Event,
           *, max_tokens: int = 512) -> tuple[list[ReviewAction], list[dict]]:
    client.check_model()
    client.back_off(canceled)
    evidence = {item["id"]: item for item in observations}
    messages = [{"role": "system", "content": PREFIX},
                {"role": "user", "content": json.dumps({"phase": phase, "observations": observations},
                                                       separators=(",", ":"))}]
    trace = []
    related = [item["reference"] for item in observations if item["reference"]]
    enable_tools = phase == "correlation" and len(related) > len(set(related))
    for round_number in range(2 if enable_tools else 1):
        if canceled.is_set():
            raise ModelError("Review canceled")
        tools = TOOLS if enable_tools and round_number == 0 else []
        answer = client.chat(messages, tools, max_tokens)
        calls = answer.get("tool_calls") if tools else None
        if not calls:
            try:
                content = answer.get("content")
                if not isinstance(content, str) or len(content) > 100_000:
                    raise ValueError
                result = ReviewResult.model_validate_json(content)
            except (ValidationError, ValueError, RecursionError):
                if tools:
                    messages.append({"role": "user", "content": "Return the required JSON object using the observations provided."})
                    continue
                raise ModelError("Review response failed schema validation") from None
            accepted = []
            for action in result.actions:
                if not all(identity in evidence for identity in action.evidence_ids):
                    continue
                if action.action == "finding" and (not action.category or not action.severity):
                    continue
                accepted.append(action)
            return accepted, trace
        if not isinstance(calls, list):
            raise ModelError("Malformed tool calls")
        calls = calls[:8]
        safe_calls = []
        outputs = []
        for call in calls:
            if not isinstance(call, dict) or not isinstance(call.get("function"), dict):
                raise ModelError("Malformed tool call")
            identifier = call.get("id", "")
            if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", identifier):
                raise ModelError("Malformed tool call ID")
            function = call["function"]
            name = function.get("name")
            if not isinstance(name, str) or name not in ARGUMENTS:
                raise ModelError("Unknown review tool")
            argument = ARGUMENTS[name]
            value = tool_argument(function, argument)
            safe_value = value if (
                value in RULES if argument == "rule_id" else
                value in evidence if argument == "evidence_id" else
                bool(value) and any(value == item["reference"] for item in evidence.values())
            ) else ""
            trace.append({"skill": name, "version": SKILL_VERSION})
            safe_calls.append({"id": identifier, "type": "function", "function": {
                "name": name, "arguments": json.dumps({argument: safe_value})}})
            outputs.append({"role": "tool", "tool_call_id": identifier,
                            "content": json.dumps(registry(name, safe_value, evidence))})
        messages.append({"role": "assistant", "tool_calls": safe_calls})
        messages.extend(outputs)
        messages.append({"role": "user", "content": "Tool budget used. Return the required JSON object now."})
    raise ModelError("Review did not complete")
