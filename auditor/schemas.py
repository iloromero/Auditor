"""Stable public API shapes. Audit data is already sanitized by the worker."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from .config import AUTO_WORKER_CAP, MAX_WORKERS

Category = Literal["Security", "PHI", "PII", "Secrets"]
Severity = Literal["critical", "high", "medium", "low"]
Confidence = Literal["high", "medium", "low"]
VerdictName = Literal["real", "review", "placeholder", "not_sensitive"]
VerdictFilter = Literal["visible", "real", "review", "hidden", "all"]
Scope = Literal["Auditor/Target", "Test corpus", "Synthetic fixtures"]


class Info(BaseModel):
    name: str = Field(description="Auditor service name.")
    version: str = Field(description="Auditor release version.")
    description: str = Field(description="Service purpose.")
    docs: str | None = Field(description="Interactive docs path, or null when disabled.")
    openapi: str = Field(description="Machine-readable OpenAPI path.")
    health: str = Field(description="Liveness check path.")
    hint: str = Field(description="Suggested first operation for a new client.")


class Health(BaseModel):
    status: Literal["ok"] = Field(description="Ok while this web process can serve requests.")


class APIError(BaseModel):
    code: str = Field(description="Stable error type.")
    message: str = Field(description="Human-readable error summary.")
    request_id: str = Field(description="Opaque identifier for this error occurrence.")
    field_errors: list[str] = Field(description="Request fields that failed validation.")


class LockSettings(BaseModel):
    idle_minutes: int = Field(default=10, ge=1, le=240, description="Minutes without keyboard, mouse or touch input before the dashboard locks its screen.",
                              examples=[10])


class PerformanceSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    scan_workers: int = Field(default=0, ge=0, le=MAX_WORKERS,
                              description=f"Worker processes for the file scan of new audits. 0 means Auto: one fewer than the "
                                          f"available CPUs, at most {AUTO_WORKER_CAP}. 1 to {MAX_WORKERS} sets a fixed count.",
                              examples=[0, 8])


class PerformanceView(PerformanceSettings):
    cpus: int = Field(description="Logical CPUs Auditor may use on this computer: its CPU affinity, reduced by any container or cgroup CPU limit.",
                      examples=[32])
    auto_workers: int = Field(description="Workers Auto uses on this computer: the capped default, or the `workers` value of limits.json when set.",
                              examples=[16])
    auto_cap: int = Field(description="The most workers Auto ever picks, however many CPUs there are.", examples=[AUTO_WORKER_CAP])
    max_workers: int = Field(description="The highest fixed worker count allowed. The scan sandbox's open-file and task limits grow with the count.",
                             examples=[MAX_WORKERS])
    effective_workers: int = Field(description="Workers the next audit will start, before any reduction for audits with fewer files.",
                                   examples=[16])
    worker_memory_mib: int = Field(description="Memory limit of each worker in MiB; the scan's total memory limit grows with the worker count.",
                                   examples=[2048])
    memory_mib: int | None = Field(default=None, description="Physical memory of this computer in MiB, or null when unknown. The dashboard warns when the scan's memory limit for the next audit is larger.",
                                   examples=[131072])


class LockView(LockSettings):
    password_required: bool = Field(default=False, description="True when an unlock password is set; the lock screen then asks for it.")
    https_url: str | None = Field(default=None, description="The dashboard's HTTPS address, when the installation sets AUDITOR_HTTPS_URL. The lock screen links to it from plain HTTP.")


class UnlockRequest(BaseModel):
    password: str | None = Field(default=None, max_length=256, description="The unlock password, when one is set in Settings → Screen lock. Omit it otherwise.")


class PasswordChange(BaseModel):
    current_password: str | None = Field(default=None, max_length=256, description="The password in use now. Required when one is set.")
    new_password: str | None = Field(default=None, min_length=8, max_length=256, description="The new unlock password (8 to 256 characters). Null or omitted removes the password, making the dashboard passwordless.",
                                     examples=["correct horse battery"])


class PasswordState(BaseModel):
    password_required: bool = Field(description="True when an unlock password is now set.")
    message: str = Field(description="What changed.")


class SessionView(BaseModel):
    csrf: str = Field(description="Session token to send in X-Auditor-CSRF for state changes.")


class Action(BaseModel):
    status: str = Field(description="Action outcome.")


class Preview(BaseModel):
    count: int = Field(description="Regular files counted in the second inventory.")
    folders: int = Field(description="Subfolders counted in the second inventory, excluding the input root.")
    bytes: int = Field(description="Regular file bytes in the second inventory.")
    changing: bool = Field(description="Whether metadata changed between the two preview inventories.")
    partial: bool = Field(description="Whether either inventory was incomplete.")


class AuditSummary(BaseModel):
    id: str = Field(description="Server-generated 24-character hexadecimal audit ID.")
    scope: Scope = Field(description="Production input or a synthetic fixture scope.")
    status: str = Field(description="Audit outcome or current run state.")
    started: str = Field(description="Original scan start timestamp in ISO 8601 format.")
    ended: str | None = Field(description="Last report preparation timestamp, or null if awaiting the first report.")
    report: str | None = Field(description="Published report filename, or null if there is no report.")
    phases: list[str] = Field(description="Current processing phases.")


class Count(BaseModel):
    category: Category = Field(description="Finding category.")
    severity: Severity = Field(description="Finding severity.")
    count: int = Field(description="Number of matching findings.")


class StageComponent(BaseModel):
    name: str = Field(description="Component of the stage, such as content extraction or one rule pack.", examples=["Gitleaks"])
    description: str = Field(description="What the component does.")
    checked: int = Field(description="Parts it has handled so far: a file, or one member of an archive, document or database.")
    busy_seconds: float = Field(description="Working time it has used so far, summed across scan workers.")
    share: float = Field(description="Its fraction (0 to 1) of the stage's working time so far.")


class ActiveItem(BaseModel):
    path: str = Field(description="Relative path of a file a scan worker has been reading for a while (the first file of its batch).")
    bytes: int = Field(description="Size of the file or batch in bytes.")
    files: int = Field(description="Files in the batch (1 for a large file or archive, which is read on its own).")
    seconds: int = Field(description="Seconds the worker has spent on it so far.")


class StageProgress(BaseModel):
    name: str = Field(description="Display name of the stage.")
    completed: int = Field(description="Completed items or batches within this stage.")
    total: int | None = Field(description="Known work count, or null for an indeterminate stage.")
    unit: str = Field(description="Unit for completed and total.")
    eta_seconds: int | None = Field(description="Estimated seconds remaining, or null until enough data is available.")
    status: Literal["waiting", "running", "done", "incomplete", "unavailable"] = Field(
        default="running", description="waiting: an earlier stage is still running. running: in progress. done: finished. "
                                       "incomplete: stopped before finishing. unavailable: could not run (see note).")
    note: str | None = Field(default=None, description="Short explanation shown with the stage, such as why it is waiting or unavailable, or the step it is on.")
    secondary: str | None = Field(default=None, description="A second count shown under the bar, such as inputs done for the data-based file scan.")
    active: list[ActiveItem] = Field(default_factory=list, description="For the file scan: files the workers have been reading for more than a few seconds, longest first.")
    components: list[StageComponent] = Field(default_factory=list, description="For the file scan: the steps every file goes through, with the parts each has handled and its share of working time. They run one after another on each file, inside the same pass, so they have no separate completion counts.")


class ModelActivity(BaseModel):
    model: str = Field(description="Endpoint role for this model.")
    task: str = Field(description="Current task or reason the model is idle.")
    observations: int = Field(description="Successfully reviewed observations with measured execution time.")
    average_seconds_per_observation: float | None = Field(description="Mean time of one request (latency), when measured. With parallel lanes, several requests run at once, so this is longer than the time per observation.")
    effective_seconds_per_observation: float | None = Field(default=None, description="Wall-clock seconds per observation with the endpoint's parallel lanes taken into account: time with at least one request in flight divided by requests answered.")
    lanes: int | None = Field(default=None, description="Parallel requests (lanes) the endpoint was allowed.")


class RuleTaskTiming(BaseModel):
    started: str | None = Field(default=None, description="ISO 8601 start timestamp, if recorded or estimated.")
    duration_seconds: float | None = Field(default=None, description="Elapsed seconds from first operation to last, or null when unavailable.")
    timing_basis: Literal["measured", "inventory", "combined", "unrecorded"] = Field(
        default="unrecorded",
        description="Measured time, measured inventory duration with estimated start, shared older scan window, or unrecorded timing.",
    )


class RuleToolDetail(RuleTaskTiming):
    name: str = Field(description="Rule system used during the offline scan.")
    description: str = Field(description="Short description of what the system checks.")


class CompletedRuleStep(RuleTaskTiming):
    name: str = Field(description="Completed offline audit stage.")
    tools: list[RuleToolDetail] = Field(default_factory=list, description="Rule systems recorded for the rules-based scan.")


class AuditView(AuditSummary):
    model_review_requested: bool | None = Field(default=None, description="Whether the local model pass was requested. Null for earlier audits.")
    affected_files: dict[str, int] = Field(description="Distinct affected files by finding category.")
    model_activity: list[ModelActivity] = Field(description="Per-model current task and recorded timing.")
    stage_progress: list[StageProgress] = Field(description="Individual active stages and their current estimates.")
    completed_rule_steps: list[str] = Field(default_factory=list, description="Completed offline audit stages in execution order.")
    rule_step_details: list[CompletedRuleStep] = Field(default_factory=list, description="Completed offline stages with their timing and rule system breakdown.")
    root_path: str | None = Field(description="Absolute production scope path, or null for synthetic fixtures.")
    pending_model_evidence: int = Field(description="Deterministic observations without a completed correlation pass.")
    total_items: int = Field(description="Filesystem items counted during inventory.")
    total_files: int | None = Field(default=None, description="Regular files in the staged tree, or null when the saved count is unavailable.")
    total_folders: int | None = Field(default=None, description="Subfolders in the staged tree, excluding the input root, or null when unavailable.")
    total_bytes: int = Field(description="Regular-file bytes counted during inventory.")
    processed_items: int = Field(description="Filesystem coverage results recorded so far.")
    processed_bytes: int = Field(description="Bytes represented by processed regular-file entries.")
    elapsed_seconds: float = Field(description="Elapsed scan time in seconds.")
    eta_seconds: int | None = Field(description="Estimated seconds remaining in the scan, when available.")
    review_note: str = Field(description="Review state and any reason it could not complete.")
    errors: list[str] = Field(description="Audit-wide errors with input values removed.")
    counts: list[Count] = Field(description="Category and severity totals of Real and Needs-review findings.")
    models: dict[str, str] = Field(description="Endpoint roles and preflight or review status.")
    verdict_counts: dict[str, int] = Field(default_factory=dict, description="Grouped findings per verdict: real, review, placeholder and not_sensitive.")
    hidden_count: int = Field(default=0, description="Findings hidden as placeholder or not sensitive.")
    osv_count: int = Field(default=0, description="Visible dependency-advisory findings, counted separately from other findings.")
    review_summary: str | None = Field(default=None, description="One-line summary of the AI review.")
    model_contributions: dict[str, dict] = Field(default_factory=dict, description="Per-model tasks, placeholders removed, real confirmed, escalations, agreement with the primary model, busy time and latency.")
    correlations: list[dict] = Field(default_factory=list, description="Cross-file links between real findings, with notes.")
    comparison: dict | None = Field(default=None, description="New, fixed and unchanged visible findings compared with the previous audit of the same scope.")
    deep_database: dict | None = Field(default=None, description="Deep database mode candidates, restores and timing.")


class Finding(BaseModel):
    id: str = Field(description="Stable finding ID.")
    evidence_ids: list[str] = Field(description="IDs of sanitized observations supporting the finding.")
    file_id: str = Field(description="Local lookup ID for the original file path.")
    path: str = Field(description="Verified root-relative file path or an unavailable notice.")
    member: str | None = Field(description="Safe archive member or document location, if applicable.")
    line: int | None = Field(description="Line in extracted text, when available.")
    column: str | None = Field(description="Known tabular column or generic labeled field.")
    category: Category = Field(description="Data or security category.")
    severity: Severity = Field(description="Operational impact rating.")
    confidence: Confidence = Field(description="Confidence in the finding.")
    rule: str = Field(description="Stable rule identifier.")
    source: str = Field(description="Rule pack or model responsible for the finding.")
    rule_version: str = Field(description="Version of the detector producing the observation.")
    rationale: str = Field(description="Why the finding was raised.")
    remediation: str = Field(description="Suggested cleanup or verification.")
    evidence: str = Field(description="Typed, masked evidence and any validator result.")
    reference: str | None = Field(description="Opaque installation-scoped value correlation reference.")
    likely_test: bool = Field(description="Whether rules identified likely test data.")
    kind: str = Field(description="Extracted input type.")
    records: int = Field(description="Known record count, or zero if unavailable.")
    assessments: list[str] = Field(default_factory=list, description="Supplementary model assessments.")
    verdict: VerdictName = Field(default="real", description="Real, Needs review, Placeholder or Not sensitive.")
    verdict_reason: str = Field(default="", description="Why this verdict was given, with values removed.")
    verdict_source: str = Field(default="rules", description="Deciding source: rules, model:<id>, or operator.")
    examples: list[str] = Field(default_factory=list, description="Up to three masked examples.")
    counts: dict[str, int] = Field(default_factory=dict, description="Occurrences, distinct values and verdict breakdown.")


class FindingPage(BaseModel):
    items: list[Finding] = Field(description="Findings on the requested page.")
    total: int = Field(description="Number of findings matching the filters before pagination.")


class Coverage(BaseModel):
    id: str = Field(description="Local ID of the containing filesystem item.")
    path: str = Field(description="Verified root-relative path or an unavailable notice.")
    member: str | None = Field(description="Safe member location when this row describes a contained item.")
    status: str = Field(description="Inspected, partial, skipped, failed or review pending.")
    reasons: list[str] = Field(description="Coverage gaps or failure reasons.")
    size: int = Field(description="Size of the filesystem item in bytes.")
    kind: str | None = Field(description="Recognized input type, if known.")


class CoveragePage(BaseModel):
    items: list[Coverage] = Field(description="Inspection rows on the requested page.")
    total: int = Field(description="The number of rows before pagination.")


class AuditStart(BaseModel):
    model_review: bool = Field(default=True, description="Run the optional local model pass after the deterministic scan.")


class EndpointAddress(BaseModel):
    protocol: Literal["openai", "ollama"] = Field(default="openai", description="Server protocol: OpenAI-compatible (vLLM, llama.cpp, LM Studio and others) or Ollama's native API.")
    capacity: int | None = Field(default=None, ge=1, le=64, description="Operator-confirmed endpoint cap when it does not advertise capacity.")
    host: str = Field(default="", description="Literal IPv4 address on loopback or a private network (10.x, 172.16-31.x, 192.168.x). Empty leaves the slot unconfigured.", max_length=15, examples=["127.0.0.1"])
    port: int = Field(default=8000, description="Endpoint HTTP port.", ge=1, le=65535)
    model: str = Field(default="", description="Exact model ID advertised by the server. Empty leaves the slot unconfigured.", max_length=100, examples=["my-local-model"])


class ModelAddress(EndpointAddress):
    key_file: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$",
                                 description="Optional file name in ~/.config/auditor/keys holding a bearer token for this endpoint.")
    quiet_start: str = Field(default="", description="Optional start of daily quiet hours (local time, HH:MM) when this model gets no work. For the primary model, review pauses and can be resumed afterwards.", pattern=r"^(\d{2}:\d{2})?$")
    quiet_end: str = Field(default="", description="Optional end of daily quiet hours (local time, HH:MM).", pattern=r"^(\d{2}:\d{2})?$")


class HelperAddress(ModelAddress):
    lanes: int = Field(default=1, ge=1, le=64, description="Requested concurrent requests for this helper, capped by its endpoint.")
    enabled: bool = Field(default=False, description="Allow this helper to take review tasks it has qualified for.")


class ModelSettings(BaseModel):
    primary: ModelAddress = Field(description="Primary model endpoint: escalations, second opinions, correlation and any task no helper qualified for.")
    helper1: HelperAddress = Field(description="Helper 1: first-pass judge for the task types it qualified for.")
    helper2: HelperAddress = Field(description="Helper 2: short credential and email tasks it qualified for.")
    primary_concurrency: int = Field(default=1, description="Maximum concurrent requests to the primary model.", ge=1, le=64)
    batch_size: int = Field(default=8, ge=1, le=500, deprecated=True,
                            description="Deprecated and ignored: review sends one finding per request. Still accepted and "
                                        "returned so settings saved by earlier versions keep loading.")


class DiscoveredModel(EndpointAddress):
    protocol: Literal["openai", "ollama"] = Field(description="Detected model server protocol.")
    capacity: int | None = Field(description="Advertised concurrency limit, or null when unavailable.")


class DiscoveredModels(BaseModel):
    items: list[DiscoveredModel] = Field(description="Advertised models on reachable local endpoints.")


class OriginalEvidence(BaseModel):
    detail: str | None = Field(default=None, description="Verified file property or an explanation when no representative value is readable.")
    evidence_id: str = Field(description="Verified deterministic evidence ID.")
    path: str = Field(description="Original root-relative file name.")
    member: str | None = Field(description="Original archive member or document location, if applicable.")
    line: int | None = Field(description="Line number in extracted text, if applicable.")
    column: str | None = Field(default=None, description="Label and optional column number of the illustrated source field.")
    value: str | None = Field(description="Original matched value or representative value or row from the verified source. At most 4096 characters.")
    excerpt: str | None = Field(description="Original text at the finding location, when available. At most 4096 characters.")


class EvidenceDetail(BaseModel):
    items: list[OriginalEvidence] = Field(description="Original evidence reverified on disk for this finding.")
    missing: int = Field(description="Number of evidence references that could not be reverified.")


class Violation(BaseModel):
    category: Category = Field(description="Violation category.")
    severity: Severity = Field(description="Highest applicable impact level for these occurrences.")
    rule: str = Field(description="Auditor rule family.")
    title: str = Field(description="Human-readable violation heading.")
    count: int = Field(description="Occurrences matching this violation in the file.")
    rationale: str = Field(description="Why this issue matters.")
    confidence: Confidence = Field(description="Confidence of the representative finding.")
    source: str = Field(description="Tool or model supporting the representative finding.")
    remediation: str = Field(description="Recommended action for this file.")
    example: str = Field(description="Safe representative example or description of the detected pattern.")
    location: str = Field(description="Relative path and representative line or structural location when available.")
    finding_id: str = Field(description="Opaque lookup reference for authorized original evidence.")
    likely_test: bool = Field(description="Whether these issue occurrences were flagged as likely examples.")
    verdict: VerdictName = Field(default="real", description="Real, Needs review, Placeholder or Not sensitive.")
    verdict_label: str = Field(default="Real", description="Display label of the verdict.")
    verdict_reason: str = Field(default="", description="Why this verdict was given, with values removed.")
    verdict_source: str = Field(default="rules", description="Deciding source: rules, model:<id>, or operator.")
    counts: str = Field(default="", description="Occurrence, distinct-value and verdict counts for this group.")
    column: str | None = Field(default=None, description="Table column for row-level findings.")
    model: str | None = Field(default=None, description="Model whose verdict stands, if a model reviewed the group.")
    model_verdict: str | None = Field(default=None, description="That model's verdict.")
    agreement: bool | None = Field(default=None, description="Whether the primary model agreed with the first-pass model, when compared.")
    related: int = Field(default=0, description="Number of correlated findings in other files.")
    approximate: bool = Field(default=False, description="True when found by the approximate strings pass of a database file.")
    deep: str | None = Field(default=None, description="Deep database mode engine that produced this finding, if any.")


class AffectedFile(BaseModel):
    file_key: str = Field(description="Opaque key for stable browser updates.")
    filename: str | None = Field(default=None, description="Affected file or archive member name without directories, when available.")
    path: str = Field(description="Path relative to the audit input root.")
    member: str | None = Field(description="Safe archive member location when the issue affects an embedded file.")
    severity: Severity = Field(description="Highest impact among matching violations.")
    count: int = Field(description="Number of matching finding instances.")
    issues: list[Violation] = Field(description="Violations and representative examples for this file.")


class SuppressRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=300, description="Why this finding is a false positive.")
    verdict: Literal["placeholder", "not_sensitive"] = Field(default="placeholder", description="Verdict future audits apply.")
    scope: Literal["value", "file-rule"] = Field(default="value", description="Match the same values in this file and rule, or every value of this rule in this file.")


class VerdictOverride(BaseModel):
    verdict: VerdictName = Field(description="Operator verdict for this finding in this audit.")
    reason: str = Field(min_length=3, max_length=300, description="Operator's reason.")


class Suppression(BaseModel):
    id: str = Field(description="Suppression ID.")
    enabled: bool = Field(default=True, description="Whether new audits apply this rule.")
    origin: Literal["finding", "settings"] = Field(default="finding", description="finding: created with Mark as false positive. settings: added in Settings.")
    title: str = Field(default="", description="Readable name of the rule family, or the custom pattern name.")
    custom_id: str | None = Field(default=None, description="Custom pattern this rule is limited to, if any.")
    path: str | None = Field(description="Relative file path, or null for a pattern rule.")
    pattern: str | None = Field(default=None, description="Path pattern, when the rule matches several files.")
    member: str | None = Field(default=None, description="Archive member, if any.")
    rule: str = Field(description="Auditor rule.")
    column: str | None = Field(default=None, description="Table column, if any.")
    verdict: str = Field(description="Verdict applied: placeholder or not_sensitive.")
    reason: str = Field(description="Operator reason.")
    created: str = Field(description="Creation time in ISO 8601.")
    values: int = Field(default=0, description="Number of value references matched; zero matches every value.")


class RuleExamples(BaseModel):
    path_pattern: str = Field(description="Example text for the Files field.")
    values: str = Field(description="Example text for the Only these values field, or a note that this type has no values.")
    column: str = Field(description="Example text for the Only this table column field, or a note that it does not apply.")
    reason: str = Field(description="Example text for the Reason field.")
    uses_values: bool = Field(description="Whether findings of this type carry individual values a rule can list.")
    uses_column: bool = Field(description="Whether findings of this type can come from a table column.")


class RuleFamily(BaseModel):
    rule: str = Field(description="Rule identifier, or * for every rule.")
    title: str = Field(description="Readable rule name.")
    custom_id: str | None = Field(default=None, description="Custom pattern ID when this entry is a custom pattern.")
    examples: RuleExamples | None = Field(default=None, description="Example text for each Add a rule field when this type is selected.")


class BuiltinCheck(BaseModel):
    id: Literal["test-paths", "placeholder-secrets", "example-identifiers", "example-emails"] = Field(description="Check family ID.")
    title: str = Field(description="Readable name.")
    description: str = Field(description="What the check treats as a placeholder.")
    enabled: bool = Field(description="Whether new audits apply the check.")


class Suppressions(BaseModel):
    items: list[Suppression] = Field(description="Stored false-positive rules, newest last.")
    builtin: list[BuiltinCheck] = Field(default_factory=list, description="Built-in placeholder check families and whether each is on.")
    families: list[RuleFamily] = Field(default_factory=list, description="Rule families a new rule can target, including custom patterns.")


class SuppressionCreate(BaseModel):
    rule: str = Field(pattern=r"^(?:\*|[a-z0-9][a-z0-9-]{1,40})$", description="Rule family to match, or * for every rule except vendor keys and private keys.",
                      examples=["credential-assignment"])
    custom_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{24}$", description="Limit the rule to one custom pattern (with rule custom-pattern).")
    path_pattern: str = Field(default="*", min_length=1, max_length=500, description="Glob on the path relative to the audit root, such as docs/* or */fixtures/*. * matches every file.",
                              examples=["*/fixtures/*"])
    values: list[Annotated[str, Field(min_length=1, max_length=500)]] = Field(default_factory=list, max_length=50,
        description="Optional exact values. Only their keyed hashes are stored. A finding matches when it contains one of them.",
        examples=[["Jane Example"]])
    column: str | None = Field(default=None, max_length=120, description="Optional table column name to limit the rule to.")
    verdict: Literal["placeholder", "not_sensitive"] = Field(default="placeholder", description="Verdict new audits apply.")
    reason: str = Field(min_length=3, max_length=300, description="Why matching findings are false positives.")


class SuppressionDraft(BaseModel):
    """A proposed rule as typed in the form. Checked loosely so Test rule can explain every problem."""
    rule: str = Field(default="", max_length=60, description="Rule family, or * for every rule.", examples=["ssn"])
    custom_id: str | None = Field(default=None, max_length=60, description="Custom pattern ID, with rule custom-pattern.")
    path_pattern: str = Field(default="*", max_length=2000, description="Glob on the path relative to Target.", examples=["exports/test_*.csv"])
    values: list[Annotated[str, Field(max_length=4000)]] = Field(default_factory=list, max_length=500, description="Optional exact values.")
    column: str | None = Field(default=None, max_length=1000, description="Optional table column.")
    verdict: str = Field(default="placeholder", max_length=40, description="placeholder or not_sensitive.")
    reason: str = Field(default="", max_length=2000, description="Why matching findings are false positives.")


class RuleTestValue(BaseModel):
    value: str = Field(description="A value Auditor detected in the sampled file, exactly as found (shown only to the operator; never stored).",
                       examples=["changeme"])
    line: int | None = Field(default=None, description="Line it was found on, when known.")
    listed: bool = Field(description="True when one of the rule's listed values equals it, so the rule would match it.")


class RuleTestExample(BaseModel):
    path: str = Field(description="Relative path (and member) of a sampled finding.")
    line: int | None = Field(default=None, description="First line of the finding, when known.")
    type: str = Field(description="Finding type.")
    column: str | None = Field(default=None, description="Table column, if any.")
    example: str = Field(description="Masked example, as audit reports show it.")
    values: list[RuleTestValue] = Field(description="Up to 10 detected values of this finding, exactly as found. Empty for findings that describe a file, a setting or a combination of identifiers.")
    distinct: int = Field(description="Distinct values the finding has in that file (it may have more than are shown).")
    verdict: str = Field(description="Verdict Auditor gives the finding without the rule.")
    hidden: bool = Field(description="True when the proposed rule would hide this finding.")


class RuleTestDetectedValue(BaseModel):
    value: str = Field(description="A detected value of the rule's finding type in the sample, exactly as found.", examples=["changeme"])
    type: str = Field(description="Finding type it was detected as.")
    findings: int = Field(description="Sampled findings (files) that contain it.")
    listed: bool = Field(description="True when one of the rule's listed values equals it.")


class RuleTestSample(BaseModel):
    target_files: int = Field(description="Files in Target.")
    matching_files: int = Field(description="Files whose path matches the rule's Files pattern.")
    scanned_files: int = Field(description="Matching files scanned for the test (at most 200).")
    skipped_files: int = Field(description="Matching files skipped to keep the test quick.")
    family_findings: int = Field(description="Sampled findings of the rule's type.")
    would_hide: int = Field(description="Sampled findings the rule would hide.")
    would_hide_real: int = Field(description="Of those, findings currently judged Real or Needs review.")
    already_hidden: int = Field(description="Of those, findings an existing rule already hides.")
    files_with_values: int | None = Field(default=None, description="Matching files whose text contains one of the listed values (scanned first); null when no values are listed.")
    detected_values: list[RuleTestDetectedValue] = Field(description="Up to 60 distinct values of the rule's type detected in the sample, listed values first: what Only these values can match.")
    examples: list[RuleTestExample] = Field(description="Up to 15 findings it would hide and 15 it would keep, with their detected values.")


class RuleTestResult(BaseModel):
    status: Literal["ok", "warning", "error"] = Field(description="error: fix before saving. warning: valid, but check the warnings. ok: works as intended.")
    summary: str = Field(description="One-sentence result.")
    problems: list[str] = Field(description="Problems that stop the rule from being saved, with how to fix them.")
    warnings: list[str] = Field(description="Reasons the rule may not work as intended.")
    notes: list[str] = Field(description="Other things to know about the rule or the test.")
    sample: RuleTestSample | None = Field(default=None, description="What the rule would do on a sample of Target, when it was checked.")


class SuppressionToggle(BaseModel):
    enabled: bool = Field(description="Turn the rule on or off for new audits.")


class BuiltinToggle(BaseModel):
    enabled: bool = Field(description="Turn the built-in check family on or off for new audits.")


class QualificationRun(BaseModel):
    status: Literal["running", "done", "failed"] = Field(description="State of the latest qualification started from the dashboard.")
    started: str | None = Field(default=None, description="When it started (ISO 8601).")
    ended: str | None = Field(default=None, description="When it ended, if it has.")
    done: int = Field(default=0, description="Test items answered so far, across models.")
    total: int = Field(default=0, description="Test items to answer, across models (0 while the set is being prepared).")
    message: str = Field(default="", description="What it is doing, or why it failed.")


class Qualification(BaseModel):
    available: bool = Field(description="Whether qualification results exist on this installation.")
    generated: str | None = Field(default=None, description="When qualification ran.")
    thresholds: dict = Field(default_factory=dict, description="Required precision on Placeholder and recall on Real.")
    set_size: int = Field(default=0, description="Labeled items in the qualification set.")
    corpus_items: int = Field(default=0, description="Items from the installation's own test corpus; the rest are built-in synthetic items.")
    models: dict = Field(default_factory=dict, description="Per model slot: the model tested, whether that slot still runs it (in_use and current_model), and per task type: precision, recall, valid JSON rate, latency and whether it qualified.")
    task_labels: dict[str, str] = Field(default_factory=dict, description="Display name of each task type.")
    configured: bool = Field(default=False, description="Whether a primary model is configured, which Run qualification needs.")
    run: QualificationRun | None = Field(default=None, description="The latest qualification started from the dashboard, if any.")


class QualificationStarted(BaseModel):
    status: str = Field(description="Confirmation that qualification started.", examples=["Qualification started."])


class AffectedFiles(BaseModel):
    items: list[AffectedFile] = Field(description="Page of affected files with violations.")
    total: int = Field(description="Affected file count before pagination.")
