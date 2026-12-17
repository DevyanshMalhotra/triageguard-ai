import re

from .knowledge import KnowledgeBase
from .schemas import Category, EvidenceKind, Incident, RetrievedEvidence, Risk


STOP_WORDS = set(
    "about across after all an and are as at be been before can could current for from has have "
    "in is it its may mock of on or reported service should so some than that the their "
    "these they this to up was were what when where which who will with would".split()
)
SOURCE_WEIGHT = {
    EvidenceKind.HEALTH: 4,
    EvidenceKind.DEPLOYMENT: 3,
    EvidenceKind.RUNBOOK: 2,
    EvidenceKind.HISTORY: 1,
}
SERVICE_TERMS = {
    "authentication": ("authentication", "login", "sign in", "auth"),
    "payments": ("payments", "checkout", "payment", "gateway"),
    "orders": ("orders", "order"),
    "notifications": ("notifications", "notification", "delivery"),
    "customer-profiles": ("customer profiles", "profile", "profiles"),
}
TOP_K = 6


def tokens(text: str) -> set[str]:
    return {word for word in re.findall(r"[a-z0-9]+", text.casefold())
            if len(word) > 1 and word not in STOP_WORDS}


def retrieve(
    kb: KnowledgeBase, incident: Incident, risks: tuple[Risk, ...], top_k: int = TOP_K
) -> tuple[RetrievedEvidence, ...]:
    if not 1 <= top_k <= TOP_K:
        raise ValueError(f"top_k must be between 1 and {TOP_K}")
    query = tokens(incident.report)
    categories = {Category(risk.value) for risk in risks}
    mentioned = {service for service, aliases in SERVICE_TERMS.items()
                 if any(re.search(rf"\b{re.escape(alias)}\b", incident.report, re.I)
                        for alias in aliases)}
    relevant_services = mentioned | {incident.service}
    widespread = Risk.OUTAGE in risks
    candidates = []
    for record in kb.records:
        if categories and record.kind == EvidenceKind.RUNBOOK and not categories.intersection(record.categories):
            continue
        same_service = incident.service in record.services
        named = bool(relevant_services.intersection(record.services))
        overlap = query & tokens(f"{record.title} {record.text}")
        protected = record.kind == EvidenceKind.RUNBOOK and bool(categories.intersection(record.categories))
        cross_health = widespread and record.kind == EvidenceKind.HEALTH
        service_context = same_service and record.kind in (EvidenceKind.HEALTH, EvidenceKind.DEPLOYMENT)
        if not (protected or service_context or cross_health or (overlap and (named or incident.service == "unknown"))):
            continue
        score = (
            45 * protected + 5 * same_service + 2 * named + 6 * cross_health
            + 3 * min(len(overlap), 8) + SOURCE_WEIGHT[record.kind]
        )
        candidates.append(RetrievedEvidence(record=record, score=score,
                                            matched_terms=tuple(sorted(overlap))[:8],
                                            protected_match=protected))
    candidates.sort(key=lambda entry: (-entry.score, entry.record.id))
    prioritized = [entry for entry in candidates if entry.protected_match]
    for kind in (EvidenceKind.HEALTH, EvidenceKind.DEPLOYMENT):
        matching = [entry for entry in candidates
                    if entry.record.kind == kind and incident.service in entry.record.services]
        if matching:
            prioritized.append(max(matching, key=lambda entry: (entry.score, entry.record.recorded_at)))
    if widespread:
        cross_service = next((entry for entry in candidates
                              if entry.record.kind == EvidenceKind.HEALTH
                              and incident.service not in entry.record.services), None)
        if cross_service:
            prioritized.append(cross_service)
    selected_ids = tuple(dict.fromkeys(entry.record.id for entry in (*prioritized, *candidates)))[:top_k]
    return tuple(entry for entry in candidates if entry.record.id in selected_ids)
