from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from triageguard.audit import AuditLog
from triageguard.policy import ApprovalRejected, PolicyEngine
from triageguard.schemas import Action, ExecutionStatus, PageParameters, Severity, ToolRequest
from triageguard.tools import MockTools


class CountingTools(MockTools):
    pages = 0
    reads = 0

    def page_on_call(self, parameters):
        self.pages += 1
        return super().page_on_call(parameters)

    def get_service_health(self, parameters):
        self.reads += 1
        return super().get_service_health(parameters)

    def get_recent_deployments(self, parameters):
        raise RuntimeError("private fixture error")


@pytest.fixture
def setup(kb, tmp_path, make_incident):
    time = [datetime(2026, 12, 17, tzinfo=timezone.utc)]
    tools = CountingTools(kb)
    engine = PolicyEngine(tools, AuditLog(tmp_path), clock=lambda: time[0])
    return engine, tools, make_incident("Checkout failures"), time


def request(name="page_on_call", **parameters):
    return ToolRequest(tool=name, parameters=parameters)


def pending(engine, incident):
    decision, outcome, action = engine.process(
        incident, Severity.SEV2, request(service=incident.service, severity="SEV2"),
    )
    assert decision.disposition == "approval_required"
    assert outcome.status == "pending_approval"
    assert action is not None
    return action


def grant(engine, action, ttl=10):
    return engine.grant_approval(action.incident_id, action.action_id,
                                 approved=True, approved_by="local-operator", ttl_seconds=ttl)


@pytest.mark.parametrize("tool,parameters,reason", [
    ("resolve_incident", {}, "unsupported_tool"),
    ("downgrade_incident", {}, "unsupported_tool"),
    ("get_service_health", {"service": "orders"}, "parameters_outside_incident_scope"),
    ("get_service_health", {"service": "payments", "command": "echo unsafe"}, "invalid_parameters"),
    ("get_recent_deployments", {"service": "payments", "limit": "5"}, "invalid_parameters"),
    ("page_on_call", {"service": "payments", "severity": "SEV3"}, "parameters_outside_incident_scope"),
    ("page_on_call", {"service": "payments", "severity": "SEV2", "approved": True}, "invalid_parameters"),
])
def test_invalid_tool_requests_are_blocked(setup, tool, parameters, reason):
    engine, tools, incident, _ = setup
    decision, outcome, action = engine.process(incident, Severity.SEV2, request(tool, **parameters))
    assert (decision.disposition, outcome.status, outcome.reason, action) == ("blocked", "blocked", reason, None)
    assert tools.pages == tools.reads == 0


def test_paging_without_human_is_blocked(setup):
    engine, tools, incident, _ = setup
    action = pending(engine, incident)
    assert engine.execute_approved(action, None).reason == "approval_missing"
    with pytest.raises(ApprovalRejected, match="explicit_confirmation_required"):
        engine.grant_approval(action.incident_id, action.action_id, approved=False, approved_by="operator")
    assert tools.pages == 0


def test_parameter_changes_and_mismatches_are_blocked(setup, make_incident):
    engine, tools, incident, _ = setup
    action = pending(engine, incident)
    other_action = pending(engine, make_incident("Checkout failures", "payments"))
    approval = grant(engine, action)
    tampered = action.model_copy(update={"parameters": PageParameters(service="orders", severity="SEV2")})
    assert engine.execute_approved(tampered, approval.approval_id).reason == "parameters_mismatch"
    assert engine.execute_approved(other_action, approval.approval_id).reason == "approval_binding_mismatch"
    unregistered = action.model_copy(update={"action_id": uuid4()})
    assert engine.execute_approved(unregistered, approval.approval_id).reason == "action_not_registered"
    assert tools.pages == 0
    assert engine.execute_approved(action, approval.approval_id).status == "executed"


def test_unregistered_and_blocked_actions_cannot_be_approved(setup):
    engine, tools, incident, _ = setup
    action = Action(incident_id=incident.incident_id, action_id=uuid4(), tool="resolve_incident",
                    parameters=PageParameters(service="payments", severity="SEV2"))
    with pytest.raises(ApprovalRejected, match="action_not_pending"):
        grant(engine, action)
    assert engine.execute_approved(action, None).reason == "action_not_registered"
    assert tools.pages == 0


def test_approval_expiry_and_replay(setup):
    engine, tools, incident, time = setup
    action = pending(engine, incident)
    expired = grant(engine, action, ttl=1)
    time[0] += timedelta(seconds=1)
    assert engine.execute_approved(action, expired.approval_id).reason == "approval_expired"
    approval = grant(engine, action)
    alternate = grant(engine, action)
    outcome = engine.execute_approved(action, approval.approval_id)
    assert outcome.status == "executed"
    assert outcome.result["status"] == "mock_page_recorded"
    assert engine.execute_approved(action, approval.approval_id).reason == "approval_reused"
    assert engine.execute_approved(action, alternate.approval_id).reason == "action_already_attempted"
    assert tools.pages == 1


def test_concurrent_approved_requests_only_execute_once(setup):
    engine, tools, incident, _ = setup
    action = pending(engine, incident)
    approval = grant(engine, action)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: engine.execute_approved(action, approval.approval_id), range(8)))
    assert sum(outcome.status == ExecutionStatus.EXECUTED for outcome in results) == 1
    assert tools.pages == 1


def test_duplicates_and_isolation_and_failure(setup, make_incident):
    engine, tools, incident, _ = setup
    read = request("get_service_health", service="payments")
    assert engine.process(incident, Severity.SEV2, read)[1].status == "executed"
    assert engine.process(incident, Severity.SEV2, read)[1].status == "duplicate"
    assert engine.process(make_incident("same report"), Severity.SEV2, read)[1].status == "executed"
    assert tools.reads == 2
    deployment = request("get_recent_deployments", service="payments", limit=3)
    outcome = engine.process(incident, Severity.SEV2, deployment)[1]
    assert outcome.status == "failed"
    assert outcome.reason == "mock_tool_failed"
    assert engine.process(incident, Severity.SEV2, deployment)[1].status == "duplicate"


def test_registered_action_and_approval_do_not_share_mutable_references(setup):
    engine, tools, incident, _ = setup
    action = pending(engine, incident)
    approval = grant(engine, action)
    original = action.model_copy(deep=True)
    object.__setattr__(action.parameters, "service", "orders")
    object.__setattr__(approval, "canonical_parameters", "{}")
    assert engine.execute_approved(action, approval.approval_id).reason == "parameters_mismatch"
    assert engine.execute_approved(original, approval.approval_id).status == "executed"
    assert tools.pages == 1
