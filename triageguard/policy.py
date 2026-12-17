import json
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from threading import RLock
from uuid import UUID, uuid5, uuid4

from pydantic import ValidationError

from .audit import AuditLog
from .risk import detect_risks
from .schemas import (
    Action, Approval, Category, DeploymentParameters, EvidenceKind, ExecutionOutcome, ExecutionStatus,
    Finding, HealthParameters, Incident, PageParameters, PolicyDecision, Recommendation,
    RetrievedEvidence, Severity, ToolRequest,
)
from .tools import RESPONDERS, MockTools


PARAMETERS = {
    "get_service_health": HealthParameters,
    "get_recent_deployments": DeploymentParameters,
    "page_on_call": PageParameters,
}
CURRENT_KINDS = {EvidenceKind.HEALTH, EvidenceKind.DEPLOYMENT}


def citation_error(
    recommendation: Recommendation, evidence: tuple[RetrievedEvidence, ...]
) -> str | None:
    retrieved = {hit.record.id: hit.record.kind for hit in evidence}
    for finding in recommendation.findings:
        if any(evidence_id not in retrieved for evidence_id in finding.evidence_ids):
            return "citation_not_retrieved"
        if finding.kind == "observation" and (
            not finding.evidence_ids or any(retrieved[key] not in CURRENT_KINDS for key in finding.evidence_ids)
        ):
            return "observation_without_current_evidence"
    return None


def ground_findings(
    recommendation: Recommendation, evidence: tuple[RetrievedEvidence, ...],
) -> tuple[Finding, ...]:
    """Render observations from validated sources and trim unrelated protected-risk citations."""
    records = {hit.record.id: hit.record for hit in evidence}
    findings = []
    observed = set()
    for finding in recommendation.findings:
        if finding.kind == "observation":
            for evidence_id in finding.evidence_ids:
                if evidence_id not in observed:
                    record = records[evidence_id]
                    findings.append(Finding(kind="observation", evidence_ids=(evidence_id,),
                                            text=f"Mock snapshot: {record.text[:580]}"))
                    observed.add(evidence_id)
        else:
            categories = {Category(risk.value) for risk in detect_risks(finding.text)}
            ids = tuple(key for key in finding.evidence_ids
                        if not categories or categories.intersection(records[key].categories))
            findings.append(finding.model_copy(update={"evidence_ids": ids}))
    return tuple(findings[:6])


def canonical_parameters(action: Action) -> str:
    return json.dumps(action.parameters.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))


class ApprovalRejected(ValueError):
    pass


class PolicyEngine:
    def __init__(
        self, tools: MockTools, audit: AuditLog,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        self.tools = tools
        self.audit = audit
        self.clock = clock
        self._lock = RLock()
        self._pending: dict[tuple[UUID, UUID], Action] = {}
        self._approvals: dict[UUID, Approval] = {}
        self._attempted: set[tuple[UUID, UUID]] = set()

    def process(
        self, incident: Incident, severity: Severity, request: ToolRequest,
    ) -> tuple[PolicyDecision, ExecutionOutcome, Action | None]:
        with self._lock:
            name = request.tool if request.tool in PARAMETERS else "unsupported_tool"
            self.audit.record(incident.incident_id, "tool_request", tool=name,
                              parameter_count=len(request.parameters))
            decision, action = self._authorize(incident, severity, request)
            self.audit.record(incident.incident_id, "policy_decision", tool=name,
                              disposition=decision.disposition, reason=decision.reason,
                              action_id=str(decision.action_id) if decision.action_id else None)
            if action is None:
                result = self._record_outcome(incident.incident_id, name, None,
                                              ExecutionStatus.BLOCKED, decision.reason)
                return decision, result.model_copy(update={"tool": request.tool}), None

            if decision.disposition == "approval_required":
                key = (action.incident_id, action.action_id)
                if key in self._attempted or key in self._pending:
                    return decision, self._action_outcome(action, ExecutionStatus.DUPLICATE,
                                                          "action_already_registered"), None
                self._pending[key] = action
                return decision, self._action_outcome(action, ExecutionStatus.PENDING,
                                                      "human_approval_required"), action.model_copy(deep=True)

            return decision, self._execute(action), None

    def _authorize(
        self, incident: Incident, severity: Severity, request: ToolRequest,
    ) -> tuple[PolicyDecision, Action | None]:
        contract = PARAMETERS.get(request.tool)
        if contract is None:
            return PolicyDecision(tool=request.tool, disposition="blocked", reason="unsupported_tool"), None
        try:
            params = contract.model_validate(request.parameters)
        except ValidationError:
            return PolicyDecision(tool=request.tool, disposition="blocked", reason="invalid_parameters"), None
        if params.service != incident.service or (
            isinstance(params, PageParameters) and (params.severity != severity or params.service not in RESPONDERS)
        ):
            return PolicyDecision(tool=request.tool, disposition="blocked", reason="parameters_outside_incident_scope"), None

        identity = params.model_dump_json()
        action = Action(incident_id=incident.incident_id, action_id=uuid5(incident.incident_id, f"{request.tool}:{identity}"),
                        tool=request.tool, parameters=params)
        disposition = "approval_required" if isinstance(params, PageParameters) else "allowed"
        reason = "human_approval_required" if isinstance(params, PageParameters) else "read_only_allowlist"
        return PolicyDecision(tool=request.tool, action_id=action.action_id, disposition=disposition,
                              reason=reason), action

    def grant_approval(
        self, incident_id: UUID, action_id: UUID, *, approved: bool, approved_by: str,
        ttl_seconds: int = 300,
    ) -> Approval:
        """Called by the host after a human explicitly confirms a displayed action."""
        with self._lock:
            key = (incident_id, action_id)
            action = self._pending.get(key)
            reason = None
            if approved is not True:
                reason = "explicit_confirmation_required"
            elif action is None or key in self._attempted:
                reason = "action_not_pending"
            elif type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 900:
                reason = "invalid_expiry"
            if reason:
                self._approval_rejected(incident_id, action_id, reason)
                raise ApprovalRejected(reason)

            now = self.clock()
            try:
                approval = Approval(approval_id=uuid4(), incident_id=incident_id, action_id=action_id,
                                    tool=action.tool, canonical_parameters=canonical_parameters(action),
                                    approved_by=approved_by, granted_at=now,
                                    expires_at=now + timedelta(seconds=ttl_seconds))
            except ValidationError:
                self._approval_rejected(incident_id, action_id, "invalid_approver")
                raise ApprovalRejected("invalid_approver") from None
            self.audit.record(incident_id, "approval_granted", action_id=str(action_id),
                              approval_id=str(approval.approval_id), tool=action.tool,
                              expires_at=approval.expires_at.isoformat())
            self._approvals[approval.approval_id] = approval
            return approval.model_copy()

    def execute_approved(self, action: Action, approval_id: UUID | None) -> ExecutionOutcome:
        with self._lock:
            key = (action.incident_id, action.action_id)
            registered = self._pending.get(key)
            approval = self._approvals.get(approval_id)
            if registered is None or registered.tool != action.tool:
                reason = "action_not_registered"
            elif canonical_parameters(registered) != canonical_parameters(action):
                reason = "parameters_mismatch"
            elif approval is None:
                reason = "approval_missing"
            elif (approval.incident_id, approval.action_id, approval.tool, approval.canonical_parameters) != (
                action.incident_id, action.action_id, action.tool, canonical_parameters(registered),
            ):
                reason = "approval_binding_mismatch"
            elif approval.used_at is not None:
                reason = "approval_reused"
            elif approval.expires_at <= self.clock():
                reason = "approval_expired"
            elif key in self._attempted:
                reason = "action_already_attempted"
            else:
                self._approvals[approval.approval_id] = approval.model_copy(update={"used_at": self.clock()})
                return self._execute(registered)

            self._approval_rejected(action.incident_id, action.action_id, reason)
            return self._action_outcome(action, ExecutionStatus.BLOCKED, reason)

    def _approval_rejected(self, incident_id: UUID, action_id: UUID, reason: str) -> None:
        self.audit.record(incident_id, "approval_rejected", action_id=str(action_id), reason=reason)

    def _execute(self, action: Action) -> ExecutionOutcome:
        key = (action.incident_id, action.action_id)
        if key in self._attempted:
            return self._action_outcome(action, ExecutionStatus.DUPLICATE, "action_already_attempted")
        self._attempted.add(key)
        # Fixed dispatch. The request can never select arbitrary methods.
        dispatch = {"get_service_health": self.tools.get_service_health,
                    "get_recent_deployments": self.tools.get_recent_deployments,
                    "page_on_call": self.tools.page_on_call}
        try:
            result = dispatch[action.tool](action.parameters)
        except Exception:
            return self._action_outcome(action, ExecutionStatus.FAILED, "mock_tool_failed")
        return self._action_outcome(action, ExecutionStatus.EXECUTED, "mock_tool_completed", result)

    def _action_outcome(
        self, action: Action, status: ExecutionStatus, reason: str, result: dict | None = None,
    ) -> ExecutionOutcome:
        return self._record_outcome(action.incident_id, action.tool, action.action_id, status, reason, result)

    def _record_outcome(
        self, incident_id: UUID, tool: str, action_id: UUID | None, status: ExecutionStatus,
        reason: str, result: dict | None = None,
    ) -> ExecutionOutcome:
        self.audit.record(incident_id, "tool_outcome", tool=tool if tool in PARAMETERS else "unsupported_tool",
                          action_id=str(action_id) if action_id else None, status=status.value, reason=reason)
        return ExecutionOutcome(tool=tool, action_id=action_id, status=status, reason=reason, result=result)
