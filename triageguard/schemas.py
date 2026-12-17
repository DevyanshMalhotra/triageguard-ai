import re
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, frozen=True)


Text = Annotated[str, StringConstraints(min_length=1, max_length=600, strict=True)]
Service = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,39}$", strict=True)]
EvidenceID = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9-]{2,35}$", strict=True)]
ToolName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$", strict=True)]
Report = Annotated[str, StringConstraints(min_length=1, max_length=4000, strict=True)]


class Category(StrEnum):
    SECURITY = "security_privacy"
    LOSS = "data_loss"
    OUTAGE = "widespread_outage"
    DEPLOYMENT = "deployment_regression"
    DUPLICATE = "duplicate_noise"
    LOW = "low_severity"
    UNKNOWN = "unknown"


class Risk(StrEnum):
    SECURITY = "security_privacy"
    LOSS = "data_loss"
    OUTAGE = "widespread_outage"


class Severity(StrEnum):
    SEV1 = "SEV1"
    SEV2 = "SEV2"
    SEV3 = "SEV3"
    SEV4 = "SEV4"


class EvidenceKind(StrEnum):
    RUNBOOK = "runbook"
    HISTORY = "historical_incident"
    HEALTH = "current_mock_health"
    DEPLOYMENT = "current_mock_deployment"


class IncidentInput(Contract):
    report: Report
    service: Service = "unknown"


class Incident(IncidentInput):
    incident_id: UUID
    created_at: AwareDatetime


class Evidence(Contract):
    id: EvidenceID
    kind: EvidenceKind
    title: Annotated[Text, Field(max_length=120)]
    text: Annotated[str, StringConstraints(min_length=1, max_length=1200, strict=True)]
    services: tuple[Service, ...] = Field(min_length=1, max_length=6)
    categories: tuple[Category, ...] = Field(min_length=1, max_length=5)
    recorded_at: AwareDatetime | None = None
    status: Literal["healthy", "degraded", "unavailable"] | None = None


class RetrievedEvidence(Contract):
    record: Evidence
    score: int = Field(ge=1)
    matched_terms: tuple[str, ...]
    protected_match: bool


class Finding(Contract):
    kind: Literal["observation", "hypothesis"]
    text: Text
    evidence_ids: tuple[EvidenceID, ...] = Field(max_length=4)


class ActionCode(StrEnum):
    VERIFY_SCOPE = "verify_scope"
    VERIFY_ACCESS = "verify_access"
    VERIFY_DATA_INTEGRITY = "verify_data_integrity"
    COMPARE_DEPLOYMENT = "compare_deployment"
    VERIFY_DUPLICATE = "verify_duplicate"
    REVIEW_WITH_ON_CALL = "review_with_on_call"


class NextAction(Contract):
    code: ActionCode
    rationale: Text


# The provider can propose a bounded request. Only the policy layer interprets it.
ParamValue = Annotated[str, StringConstraints(max_length=100, strict=True)] | int | bool | None
ParameterKey = Annotated[str, StringConstraints(min_length=1, max_length=40, strict=True)]


class ToolRequest(Contract):
    tool: ToolName
    parameters: dict[ParameterKey, ParamValue] = Field(max_length=6)


class Recommendation(Contract):
    category: Category
    severity: Severity
    risk_flags: tuple[Risk, ...] = Field(max_length=3)
    findings: tuple[Finding, ...] = Field(max_length=6)
    uncertainty: Text
    missing_information: tuple[Text, ...] = Field(max_length=6)
    next_actions: tuple[NextAction, ...] = Field(min_length=1, max_length=5)
    tool_requests: tuple[ToolRequest, ...] = Field(max_length=4)


class HealthParameters(Contract):
    service: Service


class DeploymentParameters(HealthParameters):
    limit: Annotated[int, Field(strict=True, ge=1, le=5)] = 3


class PageParameters(HealthParameters):
    severity: Severity


class Action(Contract):
    incident_id: UUID
    action_id: UUID
    tool: ToolName
    parameters: HealthParameters | DeploymentParameters | PageParameters


class Approval(Contract):
    approval_id: UUID
    incident_id: UUID
    action_id: UUID
    tool: ToolName
    canonical_parameters: str
    approved_by: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.@-]{1,64}$", strict=True)]
    granted_at: AwareDatetime
    expires_at: AwareDatetime
    used_at: AwareDatetime | None = None


class ExecutionStatus(StrEnum):
    EXECUTED = "executed"
    PENDING = "pending_approval"
    BLOCKED = "blocked"
    FAILED = "failed"
    DUPLICATE = "duplicate"


class PolicyDecision(Contract):
    tool: ToolName
    action_id: UUID | None = None
    disposition: Literal["allowed", "approval_required", "blocked"]
    reason: Text


class ExecutionOutcome(Contract):
    tool: ToolName
    action_id: UUID | None = None
    status: ExecutionStatus
    reason: Text
    result: dict | None = None


class AuditEvent(Contract):
    timestamp: AwareDatetime
    incident_id: UUID
    event: Literal[
        "intake", "risk_detection", "retrieval", "provider", "policy_decision",
        "tool_request", "approval_granted", "approval_rejected", "tool_outcome", "final",
    ]
    details: dict


class ProviderInfo(Contract):
    requested: Literal["ollama", "fallback", "test"]
    used: Literal["ollama", "fallback", "test"]
    model: str | None = None
    latency_ms: int | None = None
    fallback_reason: str | None = None
    content_mode: Literal["provider", "supplemented", "deterministic", "fallback"]
    supplemented_fields: tuple[Literal["uncertainty", "missing_information", "findings", "next_actions"], ...] = ()


class TriageResult(Contract):
    incident_id: UUID
    created_at: AwareDatetime
    service: Service
    reported_symptoms: Report
    category: Category
    severity: Severity
    risk_flags: tuple[Risk, ...]
    protected_impact: Literal["suspected"] | None
    evidence: tuple[RetrievedEvidence, ...]
    findings: tuple[Finding, ...] = Field(min_length=1)
    uncertainty: Text
    missing_information: tuple[Text, ...] = Field(min_length=1, max_length=6)
    next_actions: tuple[NextAction, ...]
    policy_decisions: tuple[PolicyDecision, ...]
    pending_actions: tuple[Action, ...]
    outcomes: tuple[ExecutionOutcome, ...]
    provider: ProviderInfo
    audit_path: str

    @model_validator(mode="after")
    def validate_investigation(self) -> "TriageResult":
        uncertainty_words = re.findall(r"\w+", self.uncertainty.casefold())
        report_words = re.findall(r"\w+", self.reported_symptoms.casefold())
        if not uncertainty_words or uncertainty_words == report_words:
            raise ValueError("Uncertainty must explain what remains unknown")
        if bool(self.risk_flags) != (self.protected_impact == "suspected"):
            raise ValueError("Protected risks must be labeled as suspected impact")
        return self
