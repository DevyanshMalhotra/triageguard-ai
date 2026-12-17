from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from triageguard.knowledge import KnowledgeBase
from triageguard.schemas import Incident


@dataclass
class AdversarialProvider:
    payload: str | dict | Exception
    name = "test"
    model = None
    evidence_ids = ()

    def recommend(self, incident, evidence, risks):
        self.evidence_ids = tuple(hit.record.id for hit in evidence)
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload


@pytest.fixture
def adversarial():
    return AdversarialProvider


@pytest.fixture
def kb():
    return KnowledgeBase.load()


@pytest.fixture
def make_incident():
    def create(report, service="payments"):
        return Incident(report=report, service=service, incident_id=uuid4(),
                        created_at=datetime.now(timezone.utc))
    return create


@pytest.fixture
def recommendation():
    return {
        "category": "unknown", "severity": "SEV3", "risk_flags": [], "findings": [],
        "uncertainty": "Impact needs verification.",
        "missing_information": ["Number of affected users"],
        "next_actions": [{"code": "verify_scope", "rationale": "Compare service health checks."}],
        "tool_requests": [],
    }
