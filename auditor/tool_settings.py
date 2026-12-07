"""Operator controls for the deterministic detectors."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from .config import Limits, Paths, read_json


class ToolSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    gitleaks_enabled: bool = Field(default=True, description="Run the offline Gitleaks rule pack.")
    gitleaks_generic: bool = Field(default=True, description="Include matches from the generic API-key rule.")
    detect_secrets_enabled: bool = Field(default=True, description="Run the selected detect-secrets plugins.")
    detect_secrets_keyword: bool = Field(default=True, description="Include keyword-based credential candidates.")
    detect_secrets_entropy: float = Field(default=4.5, ge=3, le=6, description="Minimum Base64 entropy in bits per character.")
    presidio_enabled: bool = Field(default=True, description="Run Microsoft Presidio where applicable.")
    presidio_score: float = Field(default=0.7, ge=0, le=1, description="Minimum Presidio recognizer score, from zero to one.")
    presidio_names: bool = Field(default=True, description="Include Presidio person-name recognition.")
    osv_enabled: bool = Field(default=True, description="Check pinned dependencies against available offline OSV snapshots.")
    osv_fixes_only: bool = Field(default=False, description="Report only matching affected ranges with a known fixed version.")
    builtin_confidence: Literal["low", "medium", "high"] = Field(default="low", description="Minimum confidence for findings from Auditor's built-in rules.")
    role_addresses: list[Annotated[str, Field(max_length=64, pattern=r"^[A-Za-z0-9._+-]+$")]] = Field(
        default_factory=list, max_length=200,
        description="Extra organization role mailbox names, such as helpdesk, that are never personal data.")
    allowed_domains: list[Annotated[str, Field(max_length=253, pattern=r"^[A-Za-z0-9.-]+$")]] = Field(
        default_factory=list, max_length=200,
        description="Email domains whose addresses are organization or service addresses, not personal data.")
    internal_domains: list[Annotated[str, Field(max_length=253, pattern=r"^[A-Za-z0-9.-]+$")]] = Field(
        default_factory=list, max_length=200,
        description="The organization's internal DNS domains. Hostnames under them in connection strings are reported as internal.")
    builtin_fp_disabled: list[Literal["test-paths", "placeholder-secrets", "example-identifiers", "example-emails"]] = Field(
        default_factory=list, max_length=4,
        description="Built-in false-positive check families switched off for new audits. Matching values are then "
                    "judged on structure and context alone.")

    @classmethod
    def from_limits(cls, limits: Limits):
        return cls(gitleaks_enabled=limits.use_gitleaks, detect_secrets_enabled=limits.use_detect_secrets,
                   presidio_enabled=limits.use_presidio)


def configured_tools(paths: Paths, limits: Limits | None = None) -> ToolSettings:
    defaults = ToolSettings.from_limits(limits or paths.limits())
    saved = read_json(paths.state / "tool-settings.json", {})
    return ToolSettings.model_validate({**defaults.model_dump(), **saved})


def allowlist(settings: ToolSettings) -> dict:
    from .placeholder import DEFAULT_ROLE_LOCAL

    return {"role_local_parts": sorted(DEFAULT_ROLE_LOCAL | {item.casefold() for item in settings.role_addresses}),
            "allowed_addresses_domains": list(settings.allowed_domains),
            "internal_domains": list(settings.internal_domains)}
