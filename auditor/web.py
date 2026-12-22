"""FastAPI dashboard and authenticated audit API."""


import hmac
import json
import secrets
import subprocess
import threading
import time
from pathlib import Path as LocalPath
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Path, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from . import custom_rules, pattern_test
from . import unlock as unlock_password
import os
from datetime import datetime, timezone
from .config import TARGET, Paths, installation_paths, read_json, write_json
from .detect import CATEGORIES, SEVERITIES
from .evidence_source import RestoreUnavailable, display_paths, needs_path_lookup, query_source
from .findings import HIDDEN, LABELS, VISIBLE, category_totals, comparison, groups, severity as finding_severity, verdict as finding_verdict, verdict_counts
from .isolation import clear_input, discover_local_models, launch_coordinator, worker_process
from .spotcheck import PATTERN_TEST_FILE, RULE_TEST_VALUES
from .reset import clear_history
from .report import REPORT_REVISION, report_bytes
from .jobs import ACTIVE, Busy, InvalidJob, cancel, exists, list_jobs, load_job, locked, new_id, preview, report_file
from .model import SLOTS, ModelError, as_dict, model_configuration, slot_endpoint
from .progress import completed_rule_details, completed_rule_steps, model_activity, scope_counts, stage_progress
from .placeholder import BUILTIN_CHECKS
from .tool_settings import ToolSettings, configured_tools
from .performance import performance_view, save_performance
from .schemas import (
    APIError, Action, AffectedFiles, AuditStart, AuditSummary, AuditView, BuiltinCheck, BuiltinToggle, Category, Confidence, Count,
    CoveragePage, DiscoveredModels, EvidenceDetail, FindingPage, Health, HelperAddress, Info, LockSettings, LockView, ModelAddress, PasswordChange, PasswordState, UnlockRequest, ModelSettings,
    PerformanceSettings, PerformanceView, Preview, Qualification, QualificationRun, QualificationStarted, RuleExamples, RuleFamily, RuleTestResult, RuleTestSample, SessionView, SuppressionDraft, Severity, SuppressionCreate, SuppressionToggle, SuppressRequest,
    Suppression, Suppressions, VerdictFilter, VerdictOverride,
)
from . import suppress as suppressions_store
from . import rule_test

DESCRIPTION = "Audits the fixed local input tree for sensitive data and security exposures. The HTTPS dashboard (passwordless by default, with an optional unlock password) serves sanitized findings, inspection coverage, and Word reports."
ASSETS = LocalPath(__file__).with_name("static")
COOKIE = "__Host-auditor"
COOKIE_AGE = 8 * 3600
PAGE_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
FindingID = Annotated[str, Path(pattern=r"^[a-f0-9]{24}$", description="Saved audit finding ID.")]
JobID = Annotated[str, Path(pattern=r"^[a-f0-9]{24}$", description="Server-generated audit ID.")]
Offset = Annotated[int, Query(ge=0, description="Number of matching rows to skip.")]
PageSize = Annotated[int, Query(ge=1, le=250, description="Maximum rows to return.")]


def error_docs(*codes: int) -> dict:
    messages = {
        401: "The dashboard is locked. Unlock it to start a new session.",
        403: "The HTTPS origin or session CSRF token was rejected.",
        404: "The requested audit, file, or report was unavailable.",
        409: "The audit state conflicts with the requested action.",
        413: "The request body exceeds the configured limit.",
        429: "The requested operation is temporarily limited.",
        503: "The installation or the isolated worker is unavailable.",
        422: "One or more request fields did not pass validation.",
    }
    return {code: {"description": messages[code], "model": APIError} for code in codes}


VERDICT_SETS = {"visible": VISIBLE, "real": {"real"}, "review": {"review"}, "hidden": HIDDEN,
                "all": VISIBLE | HIDDEN}


def filter_findings(items, category, severity, confidence, source, likely_test, verdict="visible"):
    allowed = VERDICT_SETS[verdict or "visible"]
    return [{**item, "severity": finding_severity(item), "verdict": finding_verdict(item)} for item in items
            if finding_verdict(item) in allowed
            and (category is None or item["category"] == category)
            and (severity is None or finding_severity(item) == severity)
            and (confidence is None or item["confidence"] == confidence)
            and (source is None or item.get("source_type", "rules") == source)
            and (likely_test is None or item["likely_test"] == likely_test)]


def pick(model: type[BaseModel], data) -> dict:
    """Saved slot values limited to the fields a settings model accepts (older files may hold extra keys)."""
    return {key: value for key, value in data.items() if key in model.model_fields and value is not None} if isinstance(data, dict) else {}


def create_app(paths: Paths | None = None, root: LocalPath = TARGET, *, fixture_workspace: LocalPath | None = None) -> FastAPI:
    injected_paths = paths
    app = FastAPI(title="Auditor", version=__version__, description=DESCRIPTION, docs_url=None, redoc_url=None)
    routes = APIRouter(tags=["Audit"])
    meta = APIRouter(tags=["Service"])
    auth = APIRouter(tags=["Session"])
    pages = APIRouter(tags=["Dashboard"])
    settings = APIRouter(prefix="/api/settings", tags=["Settings"])
    spotchecks = threading.BoundedSemaphore(2)
    rule_tests = threading.Lock()
    discovery_lock = threading.Lock()
    path_lookups = threading.BoundedSemaphore(2)
    sessions: dict[str, tuple[float, str]] = {}
    start_lock = threading.Lock()
    session_lock = threading.Lock()
    limiter = unlock_password.Limiter()

    def get_paths() -> Paths:
        return injected_paths or installation_paths()

    def fail(code: int, name: str, message: str, fields: list[str] | None = None) -> JSONResponse:
        body = APIError(code=name, message=message, request_id=new_id(), field_errors=fields or [])
        return JSONResponse(status_code=code, content=body.model_dump())

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_request: Request, error: StarletteHTTPException) -> JSONResponse:
        return fail(error.status_code, f"http_{error.status_code}", str(error.detail))

    @app.exception_handler(RequestValidationError)
    async def invalid(_request: Request, error: RequestValidationError) -> JSONResponse:
        errors = error.errors()
        # Operator-facing checks (for example "the pattern is too broad") raise value errors with a readable message.
        readable = [str(item.get("msg", "")).removeprefix("Value error, ") for item in errors if item.get("type") == "value_error"]
        return fail(422, "invalid_request", readable[0] if readable else "One or more fields failed validation.",
                    [".".join(str(part) for part in item["loc"]) for item in errors])

    @app.middleware("http")
    async def headers(request: Request, next_handler):
        length = request.headers.get("content-length")
        if length and (not length.isascii() or not length.isdigit() or len(length) > 5 or int(length) > 65536):
            response = fail(413, "request_too_large", "Request exceeds the allowed body size.")
        else:
            response = await next_handler(request)
        response.headers.update({
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; "
                                       "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        })
        if request.url.path.startswith("/fonts/") and response.status_code == 200:
            response.headers["Cache-Control"] = "public, max-age=604800, immutable"  # bundled, unchanging font files
        return response

    def origin(request: Request) -> None:
        if request.url.scheme != "https" or request.headers.get("origin") != str(request.base_url).rstrip("/"):
            raise HTTPException(403, "Open Auditor using its HTTPS address.")

    def operator(request: Request) -> str:
        if request.url.scheme != "https":
            raise HTTPException(403, "Open Auditor using its HTTPS address.")
        token = request.cookies.get(COOKIE, "")
        with session_lock:
            record = sessions.get(token)
            if record and record[0] <= time.monotonic():
                sessions.pop(token, None)
                record = None
        if not record:
            raise HTTPException(401, "Auditor is locked. Unlock it to continue.")
        return record[1]

    def mutation(request: Request, csrf: Annotated[str, Depends(operator)],
                 supplied: Annotated[str | None, Header(alias="X-Auditor-CSRF",
                                                        description="Current session CSRF token.")] = None) -> None:
        origin(request)
        if not supplied or not hmac.compare_digest(supplied.encode(), csrf.encode()):
            raise HTTPException(403, "The session CSRF token is invalid.")

    def get_job(job_id: str) -> dict:
        try:
            return load_job(get_paths(), job_id)
        except InvalidJob:
            raise HTTPException(404, "Audit does not exist.") from None

    @meta.get("/api/info", summary="Describe Auditor", operation_id="service_info",
              description="Returns service identity and reference links. Public and read-only.")
    def service_info() -> Info:
        return Info(name=app.title, version=app.version, description=DESCRIPTION, docs=app.docs_url,
                    openapi="/openapi.json", health="/health",
                    hint="Open / over HTTPS and press Unlock before accessing audit results.")

    @meta.get("/health", summary="Check liveness", operation_id="health",
              description="Returns web process liveness without reading job state or contacting external services.")
    def health() -> Health:
        return Health(status="ok")

    @pages.get("/", response_class=HTMLResponse, summary="Open the dashboard", operation_id="dashboard",
               description="Serves the dashboard shell. It opens on the lock screen until the browser has an unlocked session.")
    def dashboard() -> HTMLResponse:
        return HTMLResponse((ASSETS / "index.html").read_text(encoding="utf-8"))

    @pages.get("/dashboard.css", response_class=Response, summary="Load dashboard styles", operation_id="dashboard_styles",
               description="Serves the local stylesheet. Public and read-only.",
               responses={200: {"content": {"text/css": {}}}})
    def dashboard_styles() -> Response:
        return Response((ASSETS / "dashboard.css").read_bytes(), media_type="text/css")

    @pages.get("/dashboard.js", response_class=Response, summary="Load dashboard controls", operation_id="dashboard_script",
               description="Serves the local dashboard script. Public and read-only.",
               responses={200: {"content": {"application/javascript": {}}}})
    def dashboard_script() -> Response:
        return Response((ASSETS / "dashboard.js").read_bytes(), media_type="application/javascript")

    fonts = {path.name for path in (ASSETS / "fonts").glob("*.woff2")}

    @pages.get("/fonts/{name}", response_class=Response, summary="Load a dashboard font", operation_id="dashboard_font",
               description="Serves one of the open-licensed fonts bundled with the dashboard (WOFF2), so the dashboard looks the same offline on every installation. Only files in the bundled font folder are served. Public and read-only. Returns 404 for any other name.",
               responses={200: {"content": {"font/woff2": {}}}, **error_docs(404)})
    def dashboard_font(name: Annotated[str, Path(pattern=r"^[a-z0-9-]{1,80}\.woff2$", description="Font file name, such as newsreader-latin-wght.woff2.")]) -> Response:
        if name not in fonts:
            raise HTTPException(404, "Font not found.")
        return Response((ASSETS / "fonts" / name).read_bytes(), media_type="font/woff2")

    @auth.post("/api/login", summary="Unlock the dashboard", operation_id="login",
               description="Starts a short-lived operator session: sets a Secure, HttpOnly, SameSite=strict cookie and returns the session's CSRF token. Without an unlock password (the default) anyone who can reach the HTTPS address can unlock; when one is set in Settings → Screen lock, the body must carry it. Requires the dashboard's own HTTPS origin. Replaces the caller's previous session; not idempotent. Returns 401 for a wrong password or damaged password file and 429 after repeated failures (6 per address or 30 in total per 5 minutes).",
               responses=error_docs(401, 403, 429))
    def login(request: Request, response: Response, body: UnlockRequest | None = None) -> SessionView:
        origin(request)
        address = request.client.host if request.client else "unknown"
        if unlock_password.required(get_paths()):
            if limiter.blocked(address):
                raise HTTPException(429, "Too many wrong passwords. Try again in a few minutes.")
            if not unlock_password.verify(get_paths(), body.password if body else None):
                limiter.failed(address)
                raise HTTPException(401, "The password is not correct.")
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with session_lock:
            now = time.monotonic()
            for previous in [key for key, well in sessions.items() if well[0] <= now]:
                sessions.pop(previous)
            sessions.pop(request.cookies.get(COOKIE, ""), None)
            if len(sessions) >= 256:
                sessions.pop(min(sessions, key=lambda key: sessions[key][0]))
            sessions[token] = (now + COOKIE_AGE, csrf)
        response.set_cookie(COOKIE, token, max_age=COOKIE_AGE, secure=True, httponly=True, samesite="strict")
        return SessionView(csrf=csrf)

    @auth.get("/api/session", summary="Check the operator session", operation_id="session_info",
              description="Returns the authenticated session's CSRF token for a refreshed dashboard.",
              responses=error_docs(401, 403))
    def session_info(csrf: Annotated[str, Depends(operator)]) -> SessionView:
        return SessionView(csrf=csrf)

    @auth.post("/api/logout", summary="Lock the dashboard", operation_id="logout",
               description="Revokes the current session and clears its cookie, so the next request needs Unlock. The dashboard calls this when you press Lock or when the idle timer expires. Requires HTTPS and a valid CSRF token.",
               dependencies=[Depends(mutation)], responses=error_docs(401, 403))
    def logout(request: Request, response: Response) -> Action:
        with session_lock:
            sessions.pop(request.cookies.get(COOKIE, ""), None)
        response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
        return Action(status="Locked")

    @routes.post("/api/audits/preview", summary="Inventory the audit root", operation_id="preview_audit",
                 description="Starts a read-only, isolated worker to count files and subfolders and compare metadata across two inventories of the fixed root. Requires an operator session and CSRF token.",
                 dependencies=[Depends(mutation)], responses=error_docs(401, 403, 503))
    def preview_audit() -> Preview:
        try:
            return Preview.model_validate(preview(get_paths(), root))
        except (InvalidJob, ValueError, OSError, subprocess.TimeoutExpired):
            raise HTTPException(503, "The isolated preview worker did not return an inventory.") from None

    def start_process(job_id: str, action: str = "_coordinate", *, model_review: bool = True) -> None:
        with start_lock:
            paths = get_paths()
            paths.prepare()
            try:
                with locked(paths):
                    pass
            except Busy:
                raise HTTPException(409, "Another audit, reference update or model qualification is running.") from None
            arguments = [action, job_id]
            if action == "_coordinate":
                arguments += [str(root), "--replace-previous"]
                if not model_review:
                    arguments.append("--skip-model-pass")
            if fixture_workspace is not None:
                arguments += ["--fixture-workspace", str(fixture_workspace)]
                if action == "_coordinate":
                    arguments.append("--offline")
            if launch_coordinator(arguments, "auditor-job-" + job_id, fixture_root=root, pipe=False):
                raise HTTPException(503, "The audit coordinator could not be launched.") from None
            for _ in range(30):
                if exists(paths, job_id) and (action == "_coordinate" or load_job(get_paths(), job_id)["status"] in ACTIVE or _ > 3):
                    return
                time.sleep(0.1)
            raise HTTPException(503, "The coordinator was launched but did not record the audit.")

    @routes.post("/api/audits", summary="Start an audit", operation_id="start_audit", status_code=202,
                 description="Starts a coordinator for the fixed audit root and returns its server-assigned ID for polling. An offline worker reads input. The request can skip the optional local model pass. Before scanning, deletes every previous audit record, Word report and temporary audit file; keeps the staged input and all settings, false-positive rules and custom patterns. Requires a session and CSRF token. Returns 409 while another audit runs.",
                 dependencies=[Depends(mutation)], responses=error_docs(401, 403, 409, 413, 422, 503))
    def start_audit(body: AuditStart | None = None) -> AuditSummary:
        job_id = new_id()
        start_process(job_id, model_review=body is None or body.model_review)
        return AuditSummary.model_validate(get_job(job_id))

    @routes.delete("/api/audits", summary="Clear audit files and history", operation_id="clear_audits",
                   description="Delete all: permanently empties the fixed input folder and removes every audit record, Word report and temporary audit file. Keeps settings, false-positive rules and custom patterns. Requires HTTPS, a session, CSRF and the explicit confirmation header. Returns 409 while an audit or reference update is active.",
                   dependencies=[Depends(mutation)], responses=error_docs(401, 403, 409, 503))
    def clear_audits(confirmation: Annotated[str | None, Header(alias="X-Auditor-Confirm",
                                                                  description="Must be DELETE to confirm permanent removal.")] = None) -> Action:
        if confirmation != "DELETE":
            raise HTTPException(403, "Explicit deletion confirmation is required.")
        paths = get_paths()
        with start_lock:
            try:
                paths.prepare()
                with locked(paths):
                    if not clear_input(root, paths, "auditor-reset-" + new_id()):
                        raise HTTPException(503, "Could not clear every input. Review the input folder and retry.")
                    clear_history(paths)
            except Busy:
                raise HTTPException(409, "Wait for the active audit or cancel it before deleting files.") from None
            except (OSError, ValueError, subprocess.TimeoutExpired):
                raise HTTPException(503, "Cleanup could not finish.") from None
        return Action(status="Input files, results and reports cleared.")

    @routes.get("/api/audits", summary="List audit history", operation_id="list_audits",
                description="Returns existing audit summaries, newest first. Requires an operator session.",
                dependencies=[Depends(operator)], responses=error_docs(401, 403))
    def list_audits() -> list[AuditSummary]:
        return [AuditSummary.model_validate(item) for item in list_jobs(get_paths())]

    def pending_model(job: dict) -> list[dict]:
        if job.get("model_review_requested") is False:
            return []
        if job.get("model_review_version") == 2 or any("verdict" in item for item in job["findings"][:3]):
            if job["status"] == "Complete":
                return []
            return [item for item in job["findings"] if item.get("rule_verdict", item.get("verdict")) == "review"
                    and not item.get("model_review") and item.get("verdict_source") != "operator"]
        reviewed = {identity for batch in job.get("review_batches", [])
                    if batch["phase"] == "correlation" and batch["status"] == "reviewed"
                    for identity in batch["evidence_ids"]}
        return [item for item in job["findings"] if item.get("source_type") != "model" and item["id"] not in reviewed]

    def previous_comparison(job: dict) -> dict | None:
        if job.get("comparison") is not None and not job.get("phases"):
            return {key: job["comparison"][key] for key in ("new", "fixed", "unchanged", "previous_id", "previous_started")
                    if key in job["comparison"]}
        earlier = [item for item in list_jobs(get_paths()) if item["scope"] == job["scope"]
                   and datetime.fromisoformat(item["started"]) < datetime.fromisoformat(job["started"]) and item["status"] not in ACTIVE]
        if not earlier:
            return None
        try:
            previous = load_job(get_paths(), earlier[0]["id"])
        except InvalidJob:
            return None
        if previous.get("model_review_version") is None and not any("verdict" in item for item in previous["findings"][:5]):
            return None
        result = comparison(job["findings"], previous["findings"]) or {}
        return {"new": result["new"], "fixed": result["fixed"], "unchanged": result["unchanged"],
                "previous_id": previous["id"], "previous_started": previous["started"]}

    @routes.get("/api/audits/{job_id}", summary="Read audit status", operation_id="audit_status",
                description="Reads file and folder totals, active progress, completed offline steps and timing, rule tools used, finding totals, model status and report availability. Requires an operator session. Poll until phases are empty.",
                dependencies=[Depends(operator)], responses=error_docs(401, 403, 404, 422))
    def audit_status(job_id: JobID) -> AuditView:
        job = get_job(job_id)
        if job.get("report") and not report_file(get_paths(), job).is_file():
            job["report"] = None
        visible = [item for item in job["findings"] if finding_verdict(item) in VISIBLE]
        counts, job["affected_files"] = category_totals([item for item in visible if item["rule"] != "osv-dependency"])
        osv_counts, osv_files = category_totals([item for item in visible if item["rule"] == "osv-dependency"])
        counts.update(osv_counts)
        for name, value in osv_files.items():
            job["affected_files"][name] = job["affected_files"].get(name, 0) + value
        job["verdict_counts"] = verdict_counts(job["findings"])
        job["hidden_count"] = job["verdict_counts"]["placeholder"] + job["verdict_counts"]["not_sensitive"]
        job["osv_count"] = sum(1 for item in visible if item["rule"] == "osv-dependency")
        job["comparison"] = previous_comparison(job)
        job["correlations"] = job.get("correlations", [])[:200]
        job["total_files"], job["total_folders"] = scope_counts(job)
        job["model_activity"] = model_activity(job)
        job["root_path"] = str(TARGET) if job["scope"] == "Auditor/Target" else None
        job["pending_model_evidence"] = len(pending_model(job))
        job["stage_progress"] = stage_progress(job, job["pending_model_evidence"])
        job["completed_rule_steps"] = completed_rule_steps(job)
        job["rule_step_details"] = completed_rule_details(job, job["completed_rule_steps"])
        job["counts"] = [Count(category=category, severity=severity, count=counts[category, severity])
                         for category in CATEGORIES for severity in SEVERITIES]
        return AuditView.model_validate(job)

    def original_paths(job: dict, rows: list[dict]) -> None:
        identifiers = {}
        for row in rows:
            if needs_path_lookup(row["path"]):
                identity = row.get("file_key", row.get("file_id", row.get("id", ""))).partition("|")[0]
                identifiers[identity] = True
        paths = {}
        if identifiers and path_lookups.acquire(blocking=False):
            try:
                paths = query_source("paths", job, root, get_paths(), identifiers, 16)
            except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
                pass
            finally:
                path_lookups.release()
        display_paths(rows, paths)

    @routes.get("/api/audits/{job_id}/findings", summary="List filtered findings", operation_id="audit_findings",
                description="Returns a page of findings in severity or path order. Relative source paths are resolved by an offline worker when necessary. Requires an operator session.",
                dependencies=[Depends(operator)], responses=error_docs(401, 403, 404, 422))
    def audit_findings(
        job_id: JobID,
        category: Annotated[Category | None, Query(description="Restrict results to a finding category.")] = None,
        severity: Annotated[Severity | None, Query(description="Restrict results to one severity.")] = None,
        confidence: Annotated[Confidence | None, Query(description="Restrict results to one confidence level.")] = None,
        source: Annotated[Literal["rules", "model", "both"] | None, Query(description="Restrict results to rule, model, or combined findings.")] = None,
        likely_test: Annotated[bool | None, Query(description="Filter likely test data in or out.")] = None,
        sort: Annotated[Literal["severity", "path"], Query(description="Sort by impact or by masked path.")] = "severity",
        verdict: Annotated[VerdictFilter, Query(description="Verdicts to include. visible means Real and Needs review; hidden means Placeholder and Not sensitive.")] = "visible",
        offset: Offset = 0,
        limit: PageSize = 50,
    ) -> FindingPage:
        job = get_job(job_id)
        items = filter_findings(job["findings"], category, severity, confidence, source, likely_test, verdict)
        if sort == "path":
            items.sort(key=lambda item: (item["path"], item["member"] or "", item["line"] or 0))
        window = items[offset:offset + limit]
        original_paths(job, window)
        return FindingPage(items=window, total=len(items))

    @routes.get("/api/audits/{job_id}/affected-files", summary="List affected files and violations",
                operation_id="audit_affected_files",
                description="Returns a page of distinct affected files with filenames, relative paths, grouped violations and recommendations. An offline worker resolves saved path references when necessary. Requires an operator session.",
                dependencies=[Depends(operator)], responses=error_docs(401, 403, 404, 422))
    def audit_affected_files(
        job_id: JobID,
        category: Annotated[Category | None, Query(description="Restrict results to a finding category.")] = None,
        severity: Annotated[Severity | None, Query(description="Restrict results to one displayed severity.")] = None,
        confidence: Annotated[Confidence | None, Query(description="Restrict results to one confidence level.")] = None,
        source: Annotated[Literal["rules", "model", "both"] | None, Query(description="Restrict results to the chosen finding source.")] = None,
        likely_test: Annotated[bool | None, Query(description="Filter likely test data in or out.")] = None,
        sort: Annotated[Literal["severity", "path"], Query(description="Sort files by highest severity or saved path.")] = "severity",
        verdict: Annotated[VerdictFilter, Query(description="Verdicts to include. visible means Real and Needs review; hidden means Placeholder and Not sensitive.")] = "visible",
        offset: Offset = 0,
        limit: PageSize = 50,
    ) -> AffectedFiles:
        job = get_job(job_id)
        items = groups(filter_findings(job["findings"], category, severity, confidence, source, likely_test, verdict), sort)
        window = items[offset:offset + limit]
        original_paths(job, window)
        return AffectedFiles(items=window, total=len(items))

    @routes.post("/api/audits/{job_id}/findings/{finding_id}/original", summary="Inspect original finding evidence",
                 operation_id="spotcheck_finding",
                 description="Rechecks original values, excerpts or file properties offline without changing the audit. Database findings require a temporary restore in an isolated container and return up to three verified values per evidence ID. Safe to retry over HTTPS with an operator session and CSRF token. Responses are never cached or persisted. Returns 409 for an unavailable source, 429 for busy workers and 503 for restore failures or timeouts.",
                 dependencies=[Depends(mutation)], responses=error_docs(401, 403, 404, 409, 422, 429, 503))
    def spotcheck_finding(job_id: JobID, finding_id: FindingID) -> EvidenceDetail:
        job = get_job(job_id)
        findings = {item["id"]: item for item in job["findings"]}
        finding = findings.get(finding_id)
        if not finding:
            raise HTTPException(404, "Finding does not exist.")
        evidence: dict[str, list[str]] = {}
        for identity in finding["evidence_ids"]:
            item = findings.get(identity)
            if item and item.get("source_type") != "model":
                evidence.setdefault(item["file_id"], []).append(identity)
        if not evidence:
            return EvidenceDetail(items=[], missing=len(finding["evidence_ids"]))
        if not spotchecks.acquire(blocking=False):
            raise HTTPException(429, "Another evidence check is in progress. Try again shortly.")
        try:
            items = query_source("spotcheck", job, root, get_paths(), evidence, 42)
            found = {item["evidence_id"] for item in items}
            return EvidenceDetail(items=items, missing=sum(1 for identity in finding["evidence_ids"] if identity not in found))
        except RestoreUnavailable as error:
            raise HTTPException(503, str(error)) from None
        except ValueError:
            raise HTTPException(409, "The saved source is missing or could no longer be opened. Restore the audited files to verify this example.") from None
        except (OSError, KeyError, subprocess.TimeoutExpired):
            raise HTTPException(503, "The offline worker could not finish checking this example.") from None
        finally:
            spotchecks.release()

    @routes.post("/api/audits/{job_id}/findings/{finding_id}/suppress", summary="Mark a finding as a false positive",
                 operation_id="suppress_finding",
                 description="Stores a suppression rule (file, rule and value HMAC, or every value of the rule in the file) that future audits apply, and hides the finding in this audit. Never applies to vendor-format keys or private keys. Requires HTTPS, an operator session and CSRF token.",
                 dependencies=[Depends(mutation)], responses=error_docs(401, 403, 404, 409, 422))
    def suppress_finding(job_id: JobID, finding_id: FindingID, body: SuppressRequest) -> Suppression:
        paths = get_paths()
        with start_lock:
            job = get_job(job_id)
            if job["status"] in ACTIVE:
                raise HTTPException(409, "Wait for the audit to finish before changing verdicts.")
            finding = next((item for item in job["findings"] if item["id"] == finding_id), None)
            if finding is None:
                raise HTTPException(404, "Finding does not exist.")
            try:
                rule = suppressions_store.create(paths, finding, body.reason, body.verdict,
                                                 pattern=None)
                if body.scope == "file-rule":
                    rule["value_refs"] = []
                    stored = suppressions_store.load(paths)
                    stored[-1]["value_refs"] = []
                    suppressions_store.save(paths, stored)
            except ValueError as error:
                raise HTTPException(409, str(error)) from None
            suppressions_store.apply_to(finding, rule)
            write_json(paths.job(job_id), job)
        return Suppression(**{key: rule.get(key) for key in ("id", "path", "pattern", "member", "rule", "column", "verdict", "reason", "created")},
                           values=len(rule.get("value_refs") or []))

    @routes.post("/api/audits/{job_id}/findings/{finding_id}/verdict", summary="Override a finding's verdict",
                 operation_id="override_verdict",
                 description="Sets the operator's verdict for one finding in this audit only. The deciding source becomes operator. Requires HTTPS, an operator session and CSRF token.",
                 dependencies=[Depends(mutation)], responses=error_docs(401, 403, 404, 409, 422))
    def override_verdict(job_id: JobID, finding_id: FindingID, body: VerdictOverride) -> Action:
        paths = get_paths()
        with start_lock:
            job = get_job(job_id)
            if job["status"] in ACTIVE:
                raise HTTPException(409, "Wait for the audit to finish before changing verdicts.")
            finding = next((item for item in job["findings"] if item["id"] == finding_id), None)
            if finding is None:
                raise HTTPException(404, "Finding does not exist.")
            finding.setdefault("base_severity", finding["severity"])
            finding["verdict"] = body.verdict
            finding["verdict_source"] = "operator"
            finding["verdict_reason"] = "Operator: " + " ".join(body.reason.split())[:280]
            finding["likely_test"] = body.verdict in HIDDEN
            finding["severity"] = "low" if body.verdict in HIDDEN else finding["base_severity"]
            write_json(paths.job(job_id), job)
        return Action(status="Verdict saved for this audit.")

    def suppression_view(rule: dict, titles: dict[str, str]) -> Suppression:
        title = titles.get(rule.get("custom_id") or "") or ("Every rule" if rule.get("rule") == suppressions_store.ANY_RULE
                                                           else LABELS.get(rule.get("rule", ""), rule.get("rule", "")))
        return Suppression(**{key: rule.get(key) for key in ("id", "path", "pattern", "member", "rule", "column", "verdict", "reason", "created")},
                           values=len(rule.get("value_refs") or []), enabled=rule.get("enabled", True) is not False,
                           origin=rule.get("origin") or "finding", title=title, custom_id=rule.get("custom_id"))

    def custom_titles(paths: Paths) -> dict[str, str]:
        return {item.id: f"Custom pattern: {item.name}" for item in custom_rules.load(paths)}

    @settings.get("/suppressions", summary="List false-positive rules", operation_id="list_suppressions",
                  description="Returns the operator's false-positive rules with their on/off state, the built-in placeholder check families and whether each is on, and the rule families (including custom patterns) a new rule can target. Read-only. Requires an operator session.",
                  dependencies=[Depends(operator)], responses=error_docs(401, 403))
    def list_suppressions() -> Suppressions:
        paths = get_paths()
        titles = custom_titles(paths)
        disabled = set(configured_tools(paths).builtin_fp_disabled)
        families = [RuleFamily(rule="*", title="Every rule (except vendor keys and private keys)",
                               examples=RuleExamples(**rule_test.examples("*")))]
        families += [RuleFamily(rule=rule, title=title, examples=RuleExamples(**rule_test.examples(rule)))
                     for rule, title in sorted(LABELS.items(), key=lambda item: item[1])
                     if rule not in suppressions_store.NEVER and rule != custom_rules.RULE]
        families += [RuleFamily(rule=custom_rules.RULE, title=title, custom_id=identity,
                                examples=RuleExamples(**rule_test.examples(custom_rules.RULE))) for identity, title in titles.items()]
        return Suppressions(items=[suppression_view(rule, titles) for rule in suppressions_store.load(paths)],
                            builtin=[BuiltinCheck(id=identity, title=title, description=text, enabled=identity not in disabled)
                                     for identity, (title, text) in BUILTIN_CHECKS.items()],
                            families=families)

    @settings.post("/suppressions", summary="Add a false-positive rule", operation_id="create_suppression", status_code=201,
                   description="Stores a new false-positive rule that new audits apply: a rule family (or every family), a path glob, an optional table column and optional exact values. Values are stored only as installation-keyed hashes. Never applies to vendor-format keys or private keys. Requires HTTPS, an operator session and CSRF token. Returns 409 for a rule that would hide everything or that targets protected rules.",
                   dependencies=[Depends(mutation)], responses=error_docs(401, 403, 409, 413, 422))
    def create_suppression(body: SuppressionCreate) -> Suppression:
        paths = get_paths()
        if body.custom_id and body.rule != custom_rules.RULE:
            raise HTTPException(422, "A custom pattern rule must use the custom-pattern family.")
        try:
            rule = suppressions_store.create_manual(paths, rule=body.rule, pattern=body.path_pattern, values=body.values,
                                                    column=body.column, verdict=body.verdict, reason=body.reason,
                                                    custom_id=body.custom_id)
        except ValueError as error:
            raise HTTPException(409, str(error)) from None
        return suppression_view(rule, custom_titles(paths))

    @settings.post("/suppressions/test", summary="Test a proposed false-positive rule", operation_id="test_suppression",
                   description="Checks a proposed rule without saving it. First it explains syntax and logic problems in each field. Then, when the rule is valid, an offline, read-only worker scans a sample (at most 200 files, about 30 seconds) of the Target files that match the rule's path and the rule is applied to those findings exactly as an audit would apply it. When the rule lists values, matching files whose text contains one of them are scanned first; the values reach the worker through an owner-only state file that is deleted afterwards, never on a command line. Returns how many findings it would hide, the findings it would hide and keep with their detected values exactly as found (so the operator can copy the precise value a rule must equal), the distinct detected values, and plain-language reasons per listed value when it would hide nothing. The response is sent with Cache-Control: no-store and nothing is stored. Requires HTTPS, an operator session and CSRF token. Returns 429 while another test runs.",
                   dependencies=[Depends(mutation)], responses=error_docs(401, 403, 413, 422, 429))
    def test_suppression(draft: SuppressionDraft) -> RuleTestResult:
        paths = get_paths()
        titles = custom_titles(paths)
        body, problems, warnings, notes = rule_test.check_draft(draft.model_dump(), SuppressionCreate, set(titles))
        title = rule_test.family_title(draft.rule, titles, draft.custom_id)
        sample = None
        if body is not None and not problems:
            if not rule_tests.acquire(blocking=False):
                raise HTTPException(429, "Another rule test is running. Try again in a moment.")
            try:
                key = paths.evidence_key()
                rule = rule_test.candidate(body, key)
                listed = [value.strip() for value in body.values if value.strip()]
                if listed:
                    paths.prepare()
                    write_json(paths.state / RULE_TEST_VALUES, listed)
                with worker_process("sample", root, paths, "auditor-ruletest-" + new_id(),
                                    evidence={"pattern": rule["pattern"], "limit": 200, "values_file": str(paths.state / RULE_TEST_VALUES) if listed else None,
                                              "prefer": rule_test.likely_files(rule["rule"])},
                                    tool_settings=configured_tools(paths).model_dump(),
                                    custom_patterns=paths.state / custom_rules.FILE) as process:
                    output, _ = process.communicate(timeout=80)
                if process.returncode or not output:
                    raise ValueError("worker failed")
                existing = [item for item in suppressions_store.load(paths) if item.get("enabled", True) is not False]
                counts, more_problems, more_warnings, more_notes = rule_test.explain_sample(
                    rule, title, json.loads(output)["items"], existing, key, listed)
                problems += more_problems
                warnings += more_warnings
                notes += more_notes
                sample = RuleTestSample(**counts)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                warnings.append("The rule is valid, but the sample of Target could not be scanned, so its effect was not checked.")
            finally:
                (paths.state / RULE_TEST_VALUES).unlink(missing_ok=True)
                rule_tests.release()
        status = "error" if problems else "warning" if warnings else "ok"
        return RuleTestResult(status=status, summary=rule_test.summary(status, sample.model_dump() if sample else None, title),
                              problems=problems, warnings=warnings, notes=notes, sample=sample)

    @settings.patch("/suppressions/{rule_id}", summary="Turn a false-positive rule on or off", operation_id="toggle_suppression",
                    description="Sets whether new audits apply one stored false-positive rule; the rule is kept either way. Idempotent. Audits that already ran keep their verdicts. Requires HTTPS, an operator session and CSRF token.",
                    dependencies=[Depends(mutation)], responses=error_docs(401, 403, 404, 422))
    def toggle_suppression(rule_id: Annotated[str, Path(pattern=r"^[a-f0-9]{24}$", description="Suppression ID.")],
                           body: SuppressionToggle) -> Suppression:
        paths = get_paths()
        rule = suppressions_store.set_enabled(paths, rule_id, body.enabled)
        if rule is None:
            raise HTTPException(404, "Suppression does not exist.")
        return suppression_view(rule, custom_titles(paths))

    @settings.delete("/suppressions/{rule_id}", summary="Delete a false-positive rule", operation_id="delete_suppression",
                     description="Removes one suppression rule for future audits. Requires HTTPS, an operator session and CSRF token.",
                     dependencies=[Depends(mutation)], responses=error_docs(401, 403, 404, 422))
    def delete_suppression(rule_id: Annotated[str, Path(pattern=r"^[a-f0-9]{24}$", description="Suppression ID.")]) -> Action:
        if not suppressions_store.delete(get_paths(), rule_id):
            raise HTTPException(404, "Suppression does not exist.")
        return Action(status="Suppression removed.")

    @settings.put("/builtin-checks/{check_id}", summary="Turn a built-in placeholder check on or off",
                  operation_id="toggle_builtin_check",
                  description="Switches one built-in false-positive check family for new audits by updating the saved detection settings. With a family off, matching values are judged on structure and context alone, so more findings appear. Idempotent. Requires HTTPS, an operator session and CSRF token.",
                  dependencies=[Depends(mutation)], responses=error_docs(401, 403, 422, 503))
    def toggle_builtin_check(check_id: Annotated[Literal["test-paths", "placeholder-secrets", "example-identifiers", "example-emails"],
                                                 Path(description="Built-in check family ID.")],
                             body: BuiltinToggle) -> BuiltinCheck:
        paths = get_paths()
        try:
            current = configured_tools(paths)
            disabled = [item for item in current.builtin_fp_disabled if item != check_id]
            if not body.enabled:
                disabled.append(check_id)
            values = current.model_copy(update={"builtin_fp_disabled": sorted(disabled)})
            paths.prepare()
            write_json(paths.state / "tool-settings.json", values.model_dump())
        except (OSError, ValueError, TypeError):
            raise HTTPException(503, "Detection settings could not be saved.") from None
        title, text = BUILTIN_CHECKS[check_id]
        return BuiltinCheck(id=check_id, title=title, description=text, enabled=body.enabled)

    @settings.get("/custom-patterns", summary="List custom patterns", operation_id="list_custom_patterns",
                  description="Returns the operator's custom patterns (exact values such as names, identifier formats such as an MRN layout, or regular expressions) with their on/off state. Exact values are returned in full because the operator edits them. Read-only. Requires an operator session.",
                  dependencies=[Depends(operator)], responses=error_docs(401, 403))
    def list_custom_patterns() -> custom_rules.CustomPatterns:
        return custom_rules.CustomPatterns(items=custom_rules.load(get_paths()))

    @settings.post("/custom-patterns", summary="Add a custom pattern", operation_id="create_custom_pattern", status_code=201,
                   description="Validates and stores a new custom pattern in the owner-only state folder. New audits run it on every file, including source code, HTML and configuration. Requires HTTPS, an operator session and CSRF token. Returns 409 when the pattern limit is reached and 422 when the pattern is invalid or too broad.",
                   dependencies=[Depends(mutation)], responses=error_docs(401, 403, 409, 413, 422))
    def create_custom_pattern(body: custom_rules.CustomPatternInput) -> custom_rules.CustomPattern:
        try:
            return custom_rules.create(get_paths(), body)
        except ValueError as error:
            raise HTTPException(409, str(error)) from None

    @settings.put("/custom-patterns/{pattern_id}", summary="Replace a custom pattern", operation_id="update_custom_pattern",
                  description="Replaces one custom pattern's fields, including its on/off switch; keeps its ID and creation time. Idempotent. Applies to new audits. Requires HTTPS, an operator session and CSRF token.",
                  dependencies=[Depends(mutation)], responses=error_docs(401, 403, 404, 409, 413, 422))
    def update_custom_pattern(pattern_id: Annotated[str, Path(pattern=r"^[a-f0-9]{24}$", description="Custom pattern ID.")],
                              body: custom_rules.CustomPatternInput) -> custom_rules.CustomPattern:
        try:
            item = custom_rules.replace(get_paths(), pattern_id, body)
        except ValueError as error:
            raise HTTPException(409, str(error)) from None
        if item is None:
            raise HTTPException(404, "Custom pattern does not exist.")
        return item

    @settings.delete("/custom-patterns/{pattern_id}", summary="Delete a custom pattern", operation_id="delete_custom_pattern",
                     description="Removes one custom pattern for new audits. Findings in audits that already ran stay. Requires HTTPS, an operator session and CSRF token.",
                     dependencies=[Depends(mutation)], responses=error_docs(401, 403, 404, 422))
    def delete_custom_pattern(pattern_id: Annotated[str, Path(pattern=r"^[a-f0-9]{24}$", description="Custom pattern ID.")]) -> Action:
        if not custom_rules.delete(get_paths(), pattern_id):
            raise HTTPException(404, "Custom pattern does not exist.")
        return Action(status="Custom pattern removed.")

    @settings.post("/custom-patterns/test", summary="Test a proposed custom pattern", operation_id="test_custom_pattern",
                   description="Checks a proposed custom pattern without saving it. First it explains problems in each field, common mistakes that are valid but match nothing (such as 999 in a format), and whether it also matches ordinary text such as dates or version numbers. Then, when the pattern is valid, an offline, read-only worker searches the plain text of the Target files line by line (about 15 seconds at most) and scans a sample of at most 200 files with the audit engine, files with matches first and then documents and archives that plain search cannot read. The draft pattern reaches the worker through an owner-only state file that is deleted afterwards. Returns counts, the matched values and lines exactly as found, the audit engine's findings with overlaps with built-in checks and existing false-positive rules, and plain-language reasons when nothing matches. The response is sent with Cache-Control: no-store and nothing is stored. Requires HTTPS, an operator session and CSRF token. Returns 429 while another test runs.",
                   dependencies=[Depends(mutation)], responses=error_docs(401, 403, 413, 422, 429))
    def test_custom_pattern(draft: custom_rules.CustomPatternDraft) -> custom_rules.CustomPatternTestResult:
        paths = get_paths()
        item, problems, warnings, notes = pattern_test.check_draft(draft.model_dump())
        sample = None
        if item is not None and not problems:
            if not rule_tests.acquire(blocking=False):
                raise HTTPException(429, "Another test is running. Try again in a moment.")
            draft_file = paths.state / PATTERN_TEST_FILE
            try:
                pattern_id = draft.pattern_id or pattern_test.TEST_ID
                paths.prepare()
                paths.evidence_key()  # the worker reads it; created on first use, as audits do
                write_json(draft_file, [custom_rules.CustomPattern(**{**item.model_dump(), "enabled": True}, id=pattern_id,
                                                                   created="").model_dump()])
                with worker_process("sample", root, paths, "auditor-patterntest-" + new_id(),
                                    evidence={"pattern": "*", "limit": 200, "pattern_search": True,
                                              "prefer": pattern_test.DOCUMENT_FILES},
                                    tool_settings=configured_tools(paths).model_dump(),
                                    custom_patterns=draft_file) as process:
                    output, _ = process.communicate(timeout=80)
                if process.returncode or not output:
                    raise ValueError("worker failed")
                existing = suppressions_store.load(paths)
                counts, more_problems, more_warnings, more_notes = pattern_test.explain(
                    item, json.loads(output)["items"], existing, pattern_id)
                problems += more_problems
                warnings += more_warnings
                notes += more_notes
                sample = custom_rules.PatternTestSample(**counts)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                warnings.append("The pattern is valid, but Target could not be searched, so its matches were not checked.")
            finally:
                draft_file.unlink(missing_ok=True)
                rule_tests.release()
        status = "error" if problems else "warning" if warnings else "ok"
        return custom_rules.CustomPatternTestResult(
            status=status, summary=pattern_test.summary(status, sample.model_dump() if sample else None),
            problems=problems, warnings=warnings, notes=notes, sample=sample)

    def lock_view(saved: LockSettings | None = None) -> LockView:
        if saved is None:
            try:
                saved = LockSettings.model_validate(read_json(get_paths().state / "interface-settings.json", {}) or {})
            except (OSError, ValueError):
                saved = LockSettings()
        address = os.environ.get("AUDITOR_HTTPS_URL", "")
        return LockView(**saved.model_dump(), password_required=unlock_password.required(get_paths()),
                        https_url=address if address.startswith("https://") and len(address) < 200 else None)

    @settings.get("/lock", summary="Read the screen lock settings", operation_id="get_lock_settings",
                  description="Returns how many idle minutes pass before the dashboard locks its screen, whether an unlock password is set (never the password or its hash) and the configured HTTPS address. Public read-only settings with no audit data, so the lock screen can read them.",
                  responses=error_docs(503))
    def get_lock_settings() -> LockView:
        return lock_view()

    @settings.put("/lock/password", summary="Set, change or remove the unlock password", operation_id="save_unlock_password",
                  description="Sets an optional unlock password (8 to 256 characters, stored as an Argon2 hash in the owner-only state folder), changes it, or removes it when new_password is null, which makes the dashboard passwordless again. When a password is set, current_password must match it. Setting or changing a password signs out every other open dashboard. Requires HTTPS, an operator session and CSRF token. Returns 401 for a wrong current password and 429 after repeated failures. A forgotten password can be removed with `auditor clear-password` in a terminal on this computer.",
                  dependencies=[Depends(mutation)], responses=error_docs(401, 403, 422, 429, 503))
    def save_unlock_password(request: Request, body: PasswordChange) -> PasswordState:
        paths = get_paths()
        address = request.client.host if request.client else "unknown"
        if unlock_password.required(paths):
            if limiter.blocked(address):
                raise HTTPException(429, "Too many wrong passwords. Try again in a few minutes.")
            if not unlock_password.verify(paths, body.current_password):
                limiter.failed(address)
                raise HTTPException(401, "The current password is not correct.")
        try:
            if body.new_password is None:
                removed = unlock_password.clear(paths)
                return PasswordState(password_required=False, message="Password removed. Unlock needs no password." if removed
                                     else "No password was set. Unlock needs no password.")
            unlock_password.set_password(paths, body.new_password)
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        except OSError:
            raise HTTPException(503, "The password could not be saved.") from None
        keep = request.cookies.get(COOKIE, "")
        with session_lock:
            for token in [key for key in sessions if key != keep]:
                sessions.pop(token)
        return PasswordState(password_required=True, message="Password saved. Unlock now asks for it.")

    @settings.put("/lock", summary="Save the screen lock timer", operation_id="save_lock_settings",
                  description="Saves the idle minutes before the dashboard locks its screen. Takes effect in open dashboards on their next reload or unlock. Idempotent. Requires HTTPS, an operator session and CSRF token.",
                  dependencies=[Depends(mutation)], responses=error_docs(401, 403, 422, 503))
    def save_lock_settings(body: LockSettings) -> LockView:
        try:
            paths = get_paths()
            paths.prepare()
            write_json(paths.state / "interface-settings.json", body.model_dump())
        except (OSError, ValueError):
            raise HTTPException(503, "The lock setting could not be saved.") from None
        return lock_view(body)

    @settings.get("/performance", summary="Read the scan worker setting", operation_id="get_performance_settings",
                  description="Returns the saved scan worker setting (0 for Auto), the CPUs Auditor may use on this computer, what Auto picks here, the allowed range and the worker count the next audit will start. Read-only; inspects only CPU affinity, cgroup CPU limits and Auditor's own settings files. Requires an operator session. Returns 503 when the saved setting or limits.json cannot be read.",
                  dependencies=[Depends(operator)], responses=error_docs(401, 403, 503))
    def get_performance_settings() -> PerformanceView:
        try:
            return performance_view(get_paths())
        except (OSError, ValueError, TypeError):
            raise HTTPException(503, "The performance settings could not be loaded.") from None

    @settings.put("/performance", summary="Save the scan worker setting", operation_id="save_performance_settings",
                  description="Saves how many worker processes the file scan of new audits starts: 0 for Auto (one fewer than the available CPUs, capped) or a fixed count within the allowed range. A running audit keeps its workers. Writes only the owner-only state folder. Idempotent. Requires HTTPS, an operator session and CSRF token. Returns 422 for a count outside the allowed range.",
                  dependencies=[Depends(mutation)], responses=error_docs(401, 403, 422, 503))
    def save_performance_settings(body: PerformanceSettings) -> PerformanceView:
        try:
            paths = get_paths()
            save_performance(paths, body)
            return performance_view(paths, body)
        except (OSError, ValueError, TypeError):
            raise HTTPException(503, "The performance settings could not be saved.") from None

    @settings.get("/qualification", summary="Read model qualification", operation_id="get_qualification",
                  description="Returns this installation's latest per-model, per-task-type qualification results (precision on Placeholder, recall on Real, valid JSON rate and latency), whether each slot still runs the model that was tested, the progress of a qualification started from the dashboard, and whether a primary model is configured. A fresh installation has no results until qualification runs on its own model servers. Read-only. Requires an operator session.",
                  dependencies=[Depends(operator)], responses=error_docs(401, 403))
    def get_qualification() -> Qualification:
        from .judge import TASK_LABELS
        from .qualify import run_status
        from .review import qualification

        paths = get_paths()
        configuration = model_configuration(paths)
        current = {}
        for name, key in SLOTS.items():
            endpoint = slot_endpoint(name, configuration.get(key) or {})
            current[name] = endpoint.model if endpoint is not None else None
        state = run_status(paths)
        common = {"task_labels": dict(TASK_LABELS), "configured": current.get("Primary") is not None,
                  "run": QualificationRun.model_validate(state) if state else None}
        data = qualification(paths)
        if not data:
            return Qualification(available=False, **common)
        models = {name: {"model": entry.get("model"), "error": entry.get("error"), "overall": entry.get("overall"),
                         "task_types": entry.get("task_types", {}), "current_model": current.get(name),
                         "lanes": entry.get("lanes_used"),
                         "in_use": current.get(name) == entry.get("model")}
                  for name, entry in data.get("models", {}).items()}
        corpus = data.get("corpus_items")
        if corpus is None:
            corpus = sum(count for key, count in (data.get("set_composition") or {}).items() if key.startswith("corpus/"))
        return Qualification(available=True, generated=data.get("generated"), thresholds=data.get("thresholds", {}),
                             set_size=data.get("set_size", 0), corpus_items=corpus, models=models, **common)

    @settings.post("/qualification/run", summary="Run model qualification", operation_id="run_qualification", status_code=202,
                   description="Starts a new background qualification run on the primary server and enabled helpers. Each model answers the labeled test set (state/qualification-set.json, which scripts/qualification_set.py writes, or the built-in synthetic set when none exists; Target is never read) and is enabled per task type only if it meets the thresholds. Results replace the previous ones for the slots tested, so speed and accuracy reflect this installation. Holds the audit lock while it runs, so audits cannot start meanwhile. Requires HTTPS, an operator session and CSRF token. Returns 409 while an audit or another qualification runs and 422 when no primary model is configured.",
                   dependencies=[Depends(mutation)], responses=error_docs(401, 403, 409, 422, 503))
    def run_qualification() -> QualificationStarted:
        from .qualify import run_status

        paths = get_paths()
        if slot_endpoint("Primary", model_configuration(paths).get("primary") or {}) is None:
            raise HTTPException(422, "Configure a primary model in Settings → Models first.")
        state = run_status(paths)
        if state and state.get("status") == "running":
            raise HTTPException(409, "Qualification is already running.")
        with start_lock:
            paths.prepare()
            try:
                with locked(paths):
                    pass
            except Busy:
                raise HTTPException(409, "Wait for the running audit to finish before qualifying models.") from None
            write_json(paths.state / "qualification-run.json", {"status": "running", "started": None, "done": 0, "total": 0,
                                                               "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                                               "message": "Starting"})
            if launch_coordinator(["_qualify"], "auditor-qualify-" + new_id(), pipe=False):
                (paths.state / "qualification-run.json").unlink(missing_ok=True)
                raise HTTPException(503, "Qualification could not be launched.")
        return QualificationStarted(status="Qualification started.")

    @settings.get("/tools", summary="Read detection sensitivity", operation_id="get_tool_settings",
                  description="Returns effective local detector controls. Requires an operator session.",
                  dependencies=[Depends(operator)], responses=error_docs(401, 403, 503))
    def get_tool_settings() -> ToolSettings:
        try:
            return configured_tools(get_paths())
        except (OSError, ValueError, TypeError):
            raise HTTPException(503, "Detection settings could not be loaded.") from None

    @settings.put("/tools", summary="Save detection sensitivity", operation_id="save_tool_settings",
                  description="Atomically replaces the detector settings for future scans. Each audit preserves the settings used for its original evidence checks. Requires HTTPS, an operator session and a CSRF token.",
                  dependencies=[Depends(mutation)], responses=error_docs(401, 403, 413, 422, 503))
    def save_tool_settings(body: ToolSettings) -> ToolSettings:
        try:
            paths = get_paths()
            paths.prepare()
            write_json(paths.state / "tool-settings.json", body.model_dump())
        except (OSError, ValueError):
            raise HTTPException(503, "Detection settings could not be saved.") from None
        return body

    @settings.get("/models", summary="Read model settings", operation_id="get_model_settings",
                  description="Returns effective model IDs, addresses, limits and helper switches. Does not contact model servers. Requires an operator session.",
                  dependencies=[Depends(operator)], responses=error_docs(401, 403, 503))
    def get_model_settings() -> ModelSettings:
        try:
            options = model_configuration(get_paths())
            defaults = as_dict(read_json(get_paths().reference / "model-tuning.json", {}))
            return ModelSettings(
                primary=ModelAddress(**pick(ModelAddress, options.get("primary"))),
                helper1=HelperAddress(**pick(HelperAddress, options.get("helper1"))),
                helper2=HelperAddress(**pick(HelperAddress, options.get("helper2"))),
                primary_concurrency=options.get("primary_concurrency", defaults.get("primary_concurrency", 1)),
                batch_size=options.get("batch_size", defaults.get("batch_size", 8)),
            )
        except (ValidationError, ValueError, OSError, TypeError, AttributeError):
            raise HTTPException(503, "Model settings could not be loaded.") from None

    @settings.put("/models", summary="Save model settings", operation_id="save_model_settings",
                  description="Validates and atomically saves local model endpoints and settings. A slot with an empty address or model stays unconfigured; with no primary model, audits run rules only. Takes effect on the next audit or review resume. Requires HTTPS, an operator session and CSRF token.",
                  dependencies=[Depends(mutation)], responses=error_docs(401, 403, 413, 422, 503))
    def save_model_settings(body: ModelSettings) -> ModelSettings:
        values = body.model_dump()
        try:
            active = []
            for name, key in SLOTS.items():
                slot = values[key]
                if bool(slot["host"]) != bool(slot["model"]):
                    raise ModelError(f"{name}: enter both an address and a model ID, or leave both empty.")
                endpoint = slot_endpoint(name, slot)
                if endpoint and (key == "primary" or slot["enabled"]):
                    active.append(endpoint)
            if len({endpoint.serving_address for endpoint in active}) != len(active):
                raise ModelError("Assign each enabled model slot a different serving endpoint.")
            for slot, lanes in ((body.primary, body.primary_concurrency), (body.helper1, body.helper1.lanes), (body.helper2, body.helper2.lanes)):
                if slot.capacity is not None and lanes > slot.capacity:
                    raise ModelError("Requested lanes exceed the configured endpoint capacity.")
        except ModelError as error:
            raise HTTPException(422, str(error)) from None
        try:
            paths = get_paths()
            paths.prepare()
            write_json(paths.state / "model-settings.json", values)
        except (OSError, ValueError):
            raise HTTPException(503, "Model settings could not be saved.") from None
        return body

    @settings.post("/models/discover", summary="Discover local models", operation_id="discover_models",
                   description="Reads model catalogs and supported capacity metadata on common local model ports, the configured endpoints and learned private-network neighbors. Runs in a separate service without audit input. Returns candidates without changing settings. Requires HTTPS, a session and CSRF.",
                   dependencies=[Depends(mutation)], responses=error_docs(401, 403, 429, 503))
    def discover_models() -> DiscoveredModels:
        if not discovery_lock.acquire(blocking=False):
            raise HTTPException(429, "Another model discovery is in progress.")
        try:
            options = model_configuration(get_paths())
            endpoints = [slot_endpoint(name, options.get(key, {})) for name, key in SLOTS.items()]
            candidates = [[endpoint.host, endpoint.port, endpoint.protocol, endpoint.key_file.name if endpoint.key_file else None]
                          for endpoint in endpoints if endpoint]
            return DiscoveredModels(items=discover_local_models(candidates, "auditor-discovery-" + new_id()))
        except (ModelError, OSError, ValueError, KeyError, subprocess.SubprocessError):
            raise HTTPException(503, "Model discovery could not finish. You can enter the endpoint manually.") from None
        finally:
            discovery_lock.release()

    @routes.get("/api/audits/{job_id}/coverage", summary="List inspection coverage", operation_id="audit_coverage",
                description="Returns an inspection page for filesystem items, archive members, and files with pending model evidence. Requires an operator session.",
                dependencies=[Depends(operator)], responses=error_docs(401, 403, 404, 422))
    def audit_coverage(job_id: JobID, offset: Offset = 0, limit: PageSize = 50,
                       gaps_only: Annotated[bool, Query(description="Return partial, skipped and failed rows only.")] = True) -> CoveragePage:
        job = get_job(job_id)
        items = [row for row in [*job["coverage"], *job["members"]] if not gaps_only or row["status"] != "inspected"]
        unreviewed = {}
        for finding in pending_model(job):
            key = (finding["file_id"], finding["member"])
            if key not in unreviewed:
                unreviewed[key] = (
                    {"id": finding["file_id"], "path": finding["path"], "member": finding["member"],
                     "status": "review pending", "reasons": [], "size": 0, "kind": finding["kind"]},
                    0,
                )
            row, count = unreviewed[key]
            unreviewed[key] = (row, count + 1)
        for row, count in unreviewed.values():
            row["reasons"] = [f"{count} finding group(s) await model review"]
            items.append(row)
        window = items[offset:offset + limit]
        original_paths(job, window)
        return CoveragePage(items=window, total=len(items))

    @routes.post("/api/audits/{job_id}/cancel", summary="Request cancellation", operation_id="cancel_audit",
                 description="Records a cancellation request for the active coordinator. It stops work and attempts to publish captured findings. Requires an operator session and CSRF token.",
                 dependencies=[Depends(mutation)], responses=error_docs(401, 403, 404, 409, 422))
    def cancel_audit(job_id: JobID) -> Action:
        get_job(job_id)
        try:
            cancel(get_paths(), job_id)
        except InvalidJob:
            raise HTTPException(409, "This audit is no longer active.") from None
        return Action(status="Cancellation requested")

    @routes.post("/api/audits/{job_id}/resume", summary="Resume model review", operation_id="resume_audit",
                 description="Starts a coordinator to review captured sanitized evidence without reopening input files. Retains the original scan timestamp. Requires an operator session and CSRF token.",
                 dependencies=[Depends(mutation)], status_code=202, responses=error_docs(401, 403, 404, 409, 422, 503))
    def resume_audit(job_id: JobID) -> Action:
        job = get_job(job_id)
        if job["status"] not in {"Incomplete", "Canceled"} or not job["scan_ended"]:
            raise HTTPException(409, "This audit cannot resume review.")
        start_process(job_id, "_resume")
        return Action(status="Resume requested")

    @routes.post("/api/audits/{job_id}/finalize", summary="Finalize without completing model review",
                 operation_id="finalize_audit",
                 description="Starts report generation from captured findings and completed reviews for an incomplete audit. Publishes a report explicitly labeled as finalized without model review. Requires an operator session and CSRF token.",
                 dependencies=[Depends(mutation)], status_code=202, responses=error_docs(401, 403, 404, 409, 422, 503))
    def finalize_audit(job_id: JobID) -> Action:
        if get_job(job_id)["status"] not in {"Incomplete", "Finalized without model review"}:
            raise HTTPException(409, "Only an incomplete audit can be finalized without model review.")
        start_process(job_id, "_finalize")
        return Action(status="Finalization requested")

    @routes.get("/api/audits/{job_id}/report", response_class=FileResponse, summary="Download the Word report",
                operation_id="download_report",
                description="Returns the published Word report owned by the specified audit. Requires an operator session. An audit without a report returns 404.",
                dependencies=[Depends(operator)],
                responses={**error_docs(401, 403, 404, 422), 200: {"content": {PAGE_TYPE: {}}}})
    def download_report(job_id: JobID) -> Response:
        job = get_job(job_id)
        try:
            path = report_file(get_paths(), job)
        except InvalidJob:
            raise HTTPException(404, "No report was published for this audit.") from None
        if not path.is_file() or path.is_symlink():
            raise HTTPException(404, "The report is unavailable.")
        if job.get("report_revision") != REPORT_REVISION:
            return Response(report_bytes(job, get_paths().limits().details_per_category), media_type=PAGE_TYPE,
                            headers={"Content-Disposition": f'attachment; filename="{path.name}"'})
        return FileResponse(path, media_type=PAGE_TYPE, filename=path.name, headers={"Accept-Ranges": "none"})

    for router in (pages, meta, auth, routes, settings):
        app.include_router(router)
    return app


app = create_app()
