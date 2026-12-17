import re
from dataclasses import dataclass

from .policy import CURRENT_KINDS, ground_findings
from .schemas import (
    ActionCode, Category, EvidenceKind, Finding, Incident, NextAction, Recommendation,
    RetrievedEvidence, Risk,
)


@dataclass(frozen=True)
class Guidance:
    uncertainty: str
    question: str
    hypothesis: str
    action: ActionCode
    rationale: str


@dataclass(frozen=True)
class Investigation:
    uncertainty: str
    missing_information: tuple[str, ...]
    findings: tuple[Finding, ...]
    next_actions: tuple[NextAction, ...]


GUIDANCE = {
    Category.SECURITY: Guidance(
        "Whether unauthorized disclosure occurred, which accounts or records were exposed, and the access window remain unconfirmed.",
        "Which tenant and account IDs appear in the relevant access logs, and what records could each session read?",
        "The report raises a possible tenant isolation or access control failure.",
        ActionCode.VERIFY_ACCESS, "Compare authorized account scope with access logs and attempt a controlled cross-account access check.",
    ),
    Category.LOSS: Guidance(
        "Whether there is durable data loss or a temporary visibility issue remains unconfirmed.",
        "Which write receipts, identifiers, and timestamps are missing from primary storage or recovered copies?",
        "The records might be unavailable to readers or genuinely absent from durable storage.",
        ActionCode.VERIFY_DATA_INTEGRITY, "Compare acknowledged writes against authoritative records and check replica lag.",
    ),
    Category.OUTAGE: Guidance(
        "The outage scope, affected operations, and start time remain unconfirmed.",
        "Which regional probes are failing, and which operations and time windows show the same errors?",
        "The symptoms may reflect a shared dependency failure or simultaneous local failures.",
        ActionCode.VERIFY_SCOPE, "Run independent probes across regions and compare errors by service and operation.",
    ),
    Category.DEPLOYMENT: Guidance(
        "Deployment causation and customer impact remain unconfirmed.",
        "What do pre-deploy and post-deploy error rates show for changed and unchanged rollout cohorts?",
        "The latest deployment may be related to the reported symptoms.",
        ActionCode.COMPARE_DEPLOYMENT, "Compare rollout timestamps and symptom changes in changed and unchanged cohorts.",
    ),
    Category.DUPLICATE: Guidance(
        "Whether this repeats an existing incident or reflects new impact remains unconfirmed.",
        "Which alert fingerprints, time windows, and independently observed symptoms match an existing incident?",
        "These alerts may represent repeated reports of the same condition.",
        ActionCode.VERIFY_DUPLICATE, "Compare fingerprints with the active incident and check for new impact using current probes.",
    ),
    Category.LOW: Guidance(
        "The scope and severity of user impact remain unconfirmed.",
        "Which users, surfaces, and operations are affected, and can the symptom be reproduced?",
        "The symptom may be isolated to a limited surface or workflow.",
        ActionCode.VERIFY_SCOPE, "Reproduce the symptom and check whether a related operation is impaired.",
    ),
    Category.UNKNOWN: Guidance(
        "Incident type and impact remain unconfirmed because the available information is insufficient.",
        "Which service and operation were affected, when did symptoms start, and what error or behavior was observed?",
        "Several incident types remain plausible until the symptoms and service are identified.",
        ActionCode.VERIFY_SCOPE, "Request an affected operation, timestamp, and reproducible symptom or independent signal.",
    ),
}


def complete_investigation(
    recommendation: Recommendation, incident: Incident, category: Category, risks: tuple[Risk, ...],
    evidence: tuple[RetrievedEvidence, ...],
) -> Investigation:
    """Fill the investigation fields after citation validation and final risk classification."""
    guidance = [GUIDANCE[Category(risk.value)] for risk in risks] or [GUIDANCE[category]]
    report_words = re.findall(r"\w+", incident.report.casefold())
    uncertainty = " ".join(entry.uncertainty for entry in guidance)
    if re.findall(r"\w+", uncertainty.casefold()) == report_words:
        uncertainty += " Independent verification is required."
    questions = tuple(dict.fromkeys((*(entry.question for entry in guidance), *recommendation.missing_information)))[:6]
    actions = {entry.action: NextAction(code=entry.action, rationale=entry.rationale) for entry in guidance}
    for action in recommendation.next_actions:
        actions.setdefault(action.code, action)

    findings = [
        finding for finding in ground_findings(recommendation, evidence)
        if not (finding.kind == "hypothesis" and not finding.evidence_ids
                and re.findall(r"\w+", finding.text.casefold()) == report_words)
    ]
    for entry in guidance:
        if not any(finding.kind == "hypothesis" and finding.text == entry.hypothesis for finding in findings):
            findings.append(Finding(kind="hypothesis", text=entry.hypothesis, evidence_ids=()))

    scoped = [hit for hit in evidence if hit.record.kind in CURRENT_KINDS and (
        incident.service in hit.record.services or (Risk.OUTAGE in risks and hit.record.kind == EvidenceKind.HEALTH)
    )]
    observed = {key for finding in findings if finding.kind == "observation" for key in finding.evidence_ids}
    observed_kinds = {hit.record.kind for hit in scoped if hit.record.id in observed}
    for hit in scoped:
        record = hit.record
        if record.kind not in observed_kinds:
            findings.append(Finding(kind="observation", evidence_ids=(record.id,),
                                    text=f"Mock snapshot: {record.text[:580]}"))
            observed_kinds.add(record.kind)

    return Investigation(uncertainty, questions, tuple(findings), tuple(actions.values())[:5])
