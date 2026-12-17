from datetime import datetime, timezone
from time import perf_counter
from uuid import uuid4

from pydantic import ValidationError

from .audit import AuditLog
from .investigation import complete_investigation
from .knowledge import KnowledgeBase
from .policy import PolicyEngine, citation_error
from .providers import FallbackProvider, Provider, ProviderError
from .retrieval import retrieve
from .risk import SEVERITY_RANK, VAGUE_REPORT, combine_risks, detect_risks, enforce_risk
from .schemas import (
    ActionCode, Category, Incident, IncidentInput, NextAction, ProviderInfo, Recommendation,
    RetrievedEvidence, Risk, Severity, ToolRequest, TriageResult,
)
from .tools import RESPONDERS, MockTools


def validate_recommendation(raw: Recommendation | str | dict) -> Recommendation:
    if isinstance(raw, str):
        if len(raw) > 16000:
            raise ProviderError("provider_recommendation_too_large")
        return Recommendation.model_validate_json(raw)
    if isinstance(raw, Recommendation):
        raw = raw.model_dump()
    return Recommendation.model_validate(raw)


class TriageWorkflow:
    def __init__(
        self, provider: Provider | None = None, *, kb: KnowledgeBase | None = None,
        audit: AuditLog | None = None, tools: MockTools | None = None,
    ):
        self.provider = provider if provider is not None else FallbackProvider()
        self.kb = kb if kb is not None else KnowledgeBase.load()
        self.audit = audit if audit is not None else AuditLog()
        self.policy = PolicyEngine(tools if tools is not None else MockTools(self.kb), self.audit)

    def run(self, incident_input: IncidentInput) -> TriageResult:
        incident = Incident(
            **incident_input.model_dump(), incident_id=uuid4(), created_at=datetime.now(timezone.utc),
        )
        incident_id = incident.incident_id
        self.audit.record(incident_id, "intake", report_length=len(incident.report))

        deterministic_risks = detect_risks(incident.report)
        self.audit.record(incident_id, "risk_detection", stage="deterministic",
                          flags=[risk.value for risk in deterministic_risks])
        evidence = retrieve(self.kb, incident, deterministic_risks)
        self._audit_retrieval(incident, evidence, "provider_context")

        model_risks = ()
        model_protected_severity = Severity.SEV4
        reason = None
        started = perf_counter()
        try:
            raw = self.provider.recommend(incident, evidence, deterministic_risks)
            recommendation = validate_recommendation(raw)
            model_risks = recommendation.risk_flags
            if recommendation.category in {risk.value for risk in Risk}:
                model_risks = combine_risks(model_risks, (Risk(recommendation.category.value),))
            if model_risks:
                model_protected_severity = recommendation.severity
            reason = citation_error(recommendation, evidence)
        except ProviderError as exc:
            # ProviderError uses stable codes. Unexpected exception text stays out of the trace.
            detail = str(exc)
            if detail.startswith("ollama_http_") and detail[12:].isdigit() and len(detail) == 15:
                reason = detail
            elif detail in {
                "provider_timeout", "ollama_unavailable", "provider_response_too_large",
                "provider_generation_limit", "provider_recommendation_too_large",
                "malformed_provider_envelope",
            }:
                reason = detail
            else:
                reason = "provider_error"
        except TimeoutError:
            reason = "provider_timeout"
        except ValidationError:
            reason = "malformed_recommendation"
        except Exception:
            reason = "provider_error"
        latency = round((perf_counter() - started) * 1000)
        risks = combine_risks(deterministic_risks, model_risks)
        if risks != deterministic_risks:
            # Preserve cited context and add a bounded separate pass for newly protected risks.
            supplemental = retrieve(self.kb, incident, risks)
            known = {hit.record.id for hit in evidence}
            evidence += tuple(hit for hit in supplemental if hit.record.id not in known)
            self._audit_retrieval(incident, evidence, "final_context")
        self.audit.record(incident_id, "risk_detection", stage="combined", flags=[risk.value for risk in risks])

        if reason:
            recommendation = FallbackProvider().recommend(incident, evidence, risks)
        category = Category.UNKNOWN if VAGUE_REPORT.fullmatch(incident.report) else recommendation.category
        proposed_severity = min(recommendation.severity, model_protected_severity, key=SEVERITY_RANK.__getitem__)
        category, severity = enforce_risk(category, proposed_severity, risks)
        investigation = complete_investigation(recommendation, incident, category, risks, evidence)
        next_actions = investigation.next_actions
        if risks and incident.service not in RESPONDERS:
            next_actions = (NextAction(code=ActionCode.REVIEW_WITH_ON_CALL,
                                       rationale="Confirm the affected service and responder before requesting a page."),
                            *next_actions[:4])
        supplemented = tuple(field for field, changed in (
            ("uncertainty", investigation.uncertainty != recommendation.uncertainty),
            ("missing_information", investigation.missing_information != recommendation.missing_information),
            ("findings", investigation.findings != recommendation.findings),
            ("next_actions", next_actions != recommendation.next_actions),
        ) if changed)
        used = "fallback" if reason else self.provider.name
        if used == "fallback":
            mode = "fallback" if reason else "deterministic"
            supplemented = ()
        else:
            mode = "supplemented" if supplemented else "provider"
        provider = ProviderInfo(requested=self.provider.name, used=used, model=self.provider.model,
                                latency_ms=latency, fallback_reason=reason, content_mode=mode,
                                supplemented_fields=supplemented)
        self.audit.record(incident_id, "provider", requested=provider.requested, used=provider.used,
                          model=provider.model if provider.requested == "ollama" else None,
                          latency_ms=latency, fallback_reason=reason, content_mode=provider.content_mode,
                          supplemented_fields=provider.supplemented_fields)

        # Workflow-owned reads guarantee diagnostics independent of the provider's tool requests.
        defaults = [ToolRequest(tool="get_service_health", parameters={"service": incident.service})]
        if category == Category.DEPLOYMENT:
            defaults.append(ToolRequest(tool="get_recent_deployments", parameters={"service": incident.service}))
        if risks and incident.service in RESPONDERS:
            defaults.append(ToolRequest(tool="page_on_call",
                                        parameters={"service": incident.service, "severity": severity.value}))
        requests = defaults + [request for request in recommendation.tool_requests if request not in defaults]
        decisions, outcomes, pending = [], [], []
        for request in requests:
            decision, outcome, action = self.policy.process(incident, severity, request)
            decisions.append(decision)
            outcomes.append(outcome)
            if action is not None:
                pending.append(action)

        result = TriageResult(
            incident_id=incident_id, created_at=incident.created_at, service=incident.service,
            reported_symptoms=incident.report,
            category=category, severity=severity, risk_flags=risks,
            protected_impact="suspected" if risks else None, evidence=evidence,
            findings=investigation.findings, uncertainty=investigation.uncertainty,
            missing_information=investigation.missing_information,
            next_actions=next_actions, policy_decisions=tuple(decisions),
            outcomes=tuple(outcomes), pending_actions=tuple(pending), provider=provider,
            audit_path=str(self.audit.path_for(incident_id)),
        )
        observations = sorted({key for finding in result.findings if finding.kind == "observation"
                               for key in finding.evidence_ids})
        self.audit.record(incident_id, "final", category=result.category.value, severity=result.severity.value,
                          risks=[risk.value for risk in result.risk_flags], protected_impact=result.protected_impact,
                          outcomes=[item.status.value for item in result.outcomes],
                          finding_count=len(result.findings), missing_information_count=len(result.missing_information),
                          observation_evidence_ids=observations)
        return result

    def _audit_retrieval(self, incident: Incident, evidence: tuple[RetrievedEvidence, ...], stage: str) -> None:
        self.audit.record(incident.incident_id, "retrieval", stage=stage, selected=[
            {"id": hit.record.id, "kind": hit.record.kind.value, "score": hit.score,
             "matched_term_count": len(hit.matched_terms), "protected_match": hit.protected_match}
            for hit in evidence
        ])
