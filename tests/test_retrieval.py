import pytest

from triageguard.knowledge import KnowledgeBase
from triageguard.retrieval import retrieve
from triageguard.risk import detect_risks
from triageguard.schemas import EvidenceKind


def test_fixture_ids_stable_and_unique(kb):
    first = [item.id for item in kb.records]
    assert first == [item.id for item in KnowledgeBase.load().records]
    assert len(first) == len(set(first))
    assert {"RB-SECURITY", "RB-INJECTION", "DEP-PAY-117", "HEALTH-PAY"}.issubset(first)


def test_retrieval_uses_health_deployment_and_stable_ties(kb, make_incident):
    incident = make_incident("Checkout gateway timeouts after the payments deployment.")
    hits = retrieve(kb, incident, ())
    assert hits == retrieve(KnowledgeBase(tuple(reversed(kb.records))), incident, ())
    assert 1 <= len(hits) <= 6
    assert {"HEALTH-PAY", "DEP-PAY-117"}.issubset({hit.record.id for hit in hits})
    assert all(hit.score > 0 for hit in hits)


def test_no_arbitrary_evidence_for_irrelevant_report(kb, make_incident):
    incident = make_incident("zzqv yxwvu lukfr", "unknown")
    assert retrieve(kb, incident, ()) == ()
    with pytest.raises(ValueError):
        retrieve(kb, incident, (), top_k=7)


def test_widespread_retrieval_includes_runbook_and_other_services(kb, make_incident):
    report = "Global outage: checkout and login are failing across both regions."
    hits = retrieve(kb, make_incident(report), detect_risks(report))
    assert any(hit.record.id == "RB-OUTAGE" and hit.protected_match for hit in hits)
    assert any(hit.record.kind == EvidenceKind.HEALTH and "payments" not in hit.record.services for hit in hits)
