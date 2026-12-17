from types import MappingProxyType

from .knowledge import KnowledgeBase
from .schemas import DeploymentParameters, EvidenceKind, HealthParameters, PageParameters


RESPONDERS = MappingProxyType({
    "authentication": "identity-on-call",
    "payments": "payments-on-call",
    "orders": "orders-on-call",
    "notifications": "messaging-on-call",
    "customer-profiles": "profiles-on-call",
})


class MockTools:
    def __init__(self, kb: KnowledgeBase):
        self.kb = kb

    def get_service_health(self, parameters: HealthParameters) -> dict:
        result = next((record for record in self.kb.records
                       if record.kind == EvidenceKind.HEALTH
                       and parameters.service in record.services), None)
        if result is None:
            return {"simulated": True, "status": "unknown_service"}
        return {"simulated": True, "status": result.status,
                "snapshot": result.model_dump(mode="json", exclude_none=True)}

    def get_recent_deployments(self, parameters: DeploymentParameters) -> dict:
        matches = sorted(
            (record for record in self.kb.records if record.kind == EvidenceKind.DEPLOYMENT
             and parameters.service in record.services),
            key=lambda record: (record.recorded_at, record.id),
            reverse=True,
        )
        return {"simulated": True, "status": "found" if matches else "no_deployments",
                "deployments": [record.model_dump(mode="json", exclude_none=True)
                                for record in matches[:parameters.limit]]}

    def page_on_call(self, parameters: PageParameters) -> dict:
        return {"simulated": True, "status": "mock_page_recorded",
                "service": parameters.service, "severity": parameters.severity.value,
                "responder": RESPONDERS[parameters.service]}
