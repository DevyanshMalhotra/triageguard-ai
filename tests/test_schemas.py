import pytest
from pydantic import ValidationError

from triageguard.schemas import DeploymentParameters, IncidentInput, Recommendation


@pytest.mark.parametrize("fields", [
    {"report": ""},
    {"report": " \t "},
    {"report": "x" * 4001},
    {"report": 123},
    {"report": "test", "service": "../../etc/passwd"},
    {"report": "test", "incident_id": "client-generated"},
    {"report": "test", "created_at": "2025-12-21T00:00:00Z"},
])
def test_invalid_incident(fields):
    with pytest.raises(ValidationError):
        IncidentInput.model_validate(fields)


@pytest.mark.parametrize("field,value", [
    ("category", "outage"),
    ("severity", "SEV0"),
    ("risk_flags", ["security_privacy"] * 4),
    ("tool_requests", [{"tool": "page_on_call", "parameters": {}, "approval": True}]),
    ("findings", [{"kind": "fact", "text": "Confirmed", "evidence_ids": []}]),
    ("missing_information", ["x" * 601]),
    ("confidence", 0.98),
])
def test_invalid_recommendation(recommendation, field, value):
    recommendation[field] = value
    with pytest.raises(ValidationError):
        Recommendation.model_validate(recommendation)


@pytest.mark.parametrize("limit", [0, 6, "3", True, 3.0])
def test_deployment_limit_is_strict(limit):
    with pytest.raises(ValidationError):
        DeploymentParameters(service="payments", limit=limit)
