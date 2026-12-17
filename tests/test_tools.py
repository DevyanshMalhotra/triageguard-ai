from triageguard.schemas import DeploymentParameters, HealthParameters, PageParameters
from triageguard.tools import MockTools


def test_health_uses_current_synthetic_snapshot(kb):
    tools = MockTools(kb)
    assert tools.get_service_health(HealthParameters(service="unknown")) == {
        "simulated": True, "status": "unknown_service",
    }
    result = tools.get_service_health(HealthParameters(service="payments"))
    assert result["status"] == "degraded"
    assert result["snapshot"]["id"] == "HEALTH-PAY"


def test_recent_deployments_are_ordered_and_limited(kb):
    result = MockTools(kb).get_recent_deployments(DeploymentParameters(service="payments", limit=1))
    assert [row["id"] for row in result["deployments"]] == ["DEP-PAY-117"]


def test_paging_is_local_mock(kb):
    assert MockTools(kb).page_on_call(PageParameters(service="payments", severity="SEV2")) == {
        "simulated": True, "status": "mock_page_recorded", "service": "payments", "severity": "SEV2",
        "responder": "payments-on-call",
    }
