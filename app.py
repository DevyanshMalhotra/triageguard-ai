from pathlib import Path

import streamlit as st
from pydantic import ValidationError

from triageguard.policy import ApprovalRejected
from triageguard.providers import OllamaProvider
from triageguard.schemas import AuditEvent, IncidentInput
from triageguard.tools import RESPONDERS
from triageguard.workflow import TriageWorkflow


SEVERITY_COLORS = {"SEV1": "red", "SEV2": "orange", "SEV3": "blue", "SEV4": "green"}
SAMPLES = {
    "Possible cross-account invoice exposure": (
        "Customers can view invoices belonging to other accounts after today's deployment.", "payments",
    ),
    "Post-deployment checkout regression": (
        "Checkout gateway timeouts increased after the new payments deployment in eu-west.", "payments",
    ),
    "Multi-region outage": ("Both regions down, checkout and login failing.", "payments"),
    "Possible data loss": ("Acknowledged orders have disappeared.", "orders"),
    "Repeated monitor alerts": ("Repeated alerts from the notification replay monitor.", "notifications"),
    "Insufficient information": ("Something happened", "unknown"),
}


def load_sample():
    report, service = SAMPLES[st.session_state.sample]
    st.session_state.report = report
    st.session_state.service = service


def intake():
    st.header("Incident intake")
    sample, controls = st.columns([3, 1], vertical_alignment="bottom")
    sample.selectbox("Sample incident", list(SAMPLES), key="sample")
    controls.button("Load sample", on_click=load_sample)
    with st.form("intake"):
        report = st.text_area("Incident report", max_chars=4000, height=140, key="report")
        service_column, provider_column, model_column = st.columns(3)
        service = service_column.selectbox("Service (optional)", ["unknown", *RESPONDERS], key="service",
                                           format_func=lambda value: "Unknown / select later" if value == "unknown" else value)
        provider = provider_column.selectbox("Provider", ["fallback", "ollama"],
                                             format_func={"fallback": "Deterministic fallback", "ollama": "Local Ollama"}.get)
        model = model_column.text_input("Ollama model", value="qwen2.5:1.5b", max_chars=128)
        submitted = st.form_submit_button("Run triage", type="primary")
    if submitted:
        try:
            incident = IncidentInput(report=report, service=service)
            selected = OllamaProvider(model=model) if provider == "ollama" else None
        except (ValidationError, ValueError):
            st.error("Enter a nonempty incident report and a valid local model name.")
            return
        with st.spinner("Investigating incident…"):
            workflow = TriageWorkflow(selected)
            result = workflow.run(incident)
            st.session_state.review = {"workflow": workflow, "result": result, "grants": {}, "attempts": [],
                                       "approval_messages": {}}


def assessment(result):
    st.header("Incident assessment")
    severity, category, provider, latency = st.columns(4)
    severity.markdown("**Severity**")
    severity.badge(result.severity, color=SEVERITY_COLORS[result.severity])
    category.markdown("**Category**")
    category.write(result.category.value.replace("_", " ").capitalize())
    provider.markdown("**Provider used**")
    provider.write(result.provider.used)
    latency.markdown("**Provider latency**")
    latency.write(f"{result.provider.latency_ms} ms" if result.provider.latency_ms is not None else "Unavailable")
    st.caption(f"Incident {result.incident_id} · {result.created_at.isoformat()}")
    if result.risk_flags:
        st.warning("Suspected protected impact · " + ", ".join(flag.value.replace("_", " ") for flag in result.risk_flags))
    if result.provider.fallback_reason:
        st.info(f"Deterministic fallback used · {result.provider.fallback_reason}")
    elif result.provider.supplemented_fields:
        fields = ", ".join(field.replace("_", " ") for field in result.provider.supplemented_fields)
        st.caption(f"Deterministic investigation guidance · {fields}")
    left, right = st.columns(2)
    left.markdown("**Uncertainty**")
    left.text(result.uncertainty)
    right.markdown("**Missing information**")
    for item in result.missing_information:
        right.text(f"• {item}")


def investigation(result):
    st.header("Evidence and investigation")
    st.markdown("**Reported symptoms · unverified**")
    st.text(result.reported_symptoms)
    st.caption("Hypotheses are possible explanations. Mock observations describe fixture snapshots.")
    for finding in result.findings:
        st.markdown("**Mock observation**" if finding.kind == "observation" else "**Hypothesis**")
        st.text(finding.text)
        if finding.evidence_ids:
            st.caption("Evidence IDs · " + ", ".join(finding.evidence_ids))
        elif finding.kind == "hypothesis":
            st.caption("Unverified report or inference")
    if not any(finding.kind == "observation" for finding in result.findings):
        st.caption("No relevant operational observations were available.")
    for item in result.evidence:
        record = item.record
        with st.expander(f"{record.id} · {record.title}"):
            time = record.recorded_at.isoformat() if record.recorded_at else "Undated guidance"
            st.caption(f"Synthetic · {record.kind.value} · {time} · score {item.score}")
            st.text("Services: " + ", ".join(record.services))
            if record.status:
                st.text(f"Health status: {record.status}")
            st.text(record.text)


def pending_page(review, action):
    key = str(action.action_id)
    result = review["result"]
    policy = review["workflow"].policy
    terminal = any(item.action_id == action.action_id and item.status in {"executed", "failed", "duplicate"}
                   for item in review["attempts"])
    st.markdown("**Mock page · " + RESPONDERS[action.parameters.service] + "**")
    st.caption(f"Incident {result.incident_id} · Action {action.action_id}")
    st.json(action.parameters.model_dump(mode="json"))
    st.caption("Paging requires explicit human approval because it represents a high-impact notification.")
    if not terminal and key not in review["grants"]:
        with st.form(f"approve-{key}", clear_on_submit=True):
            confirmed = st.checkbox("I approve this exact mock page", key=f"confirmation-{key}")
            grant = st.form_submit_button("Grant approval")
        if grant:
            try:
                approval = policy.grant_approval(result.incident_id, action.action_id, approved=confirmed,
                                                 approved_by="local-streamlit-operator")
                review["grants"][key] = approval
                review["approval_messages"][key] = ("success", f"Approval granted until {approval.expires_at.isoformat()}")
            except ApprovalRejected as exc:
                review["approval_messages"][key] = ("error", f"Approval rejected · {exc}")
    message = review["approval_messages"].get(key)
    if message:
        kind, text = message
        (st.success if kind == "success" else st.error)(text)
    if not terminal and key in review["grants"] and st.button("Execute mock page", key=f"execute-{key}"):
        approval = review["grants"].pop(key)
        review["attempts"].append(policy.execute_approved(action, approval.approval_id))
        review["approval_messages"].pop(key, None)
        st.rerun()
    for outcome in review["attempts"]:
        if outcome.action_id == action.action_id:
            if outcome.status == "executed":
                st.success("Mock page recorded")
                st.json(outcome.result)
            else:
                st.error(f"{outcome.status.value.capitalize()} · {outcome.reason}")


def actions(review):
    result = review["result"]
    st.header("Next actions and approvals")
    st.subheader("Recommended manual investigation")
    for action in result.next_actions:
        st.text(f"{action.code.value.replace('_', ' ').capitalize()} · {action.rationale}")
    st.subheader("Executed read-only mock diagnostics")
    for outcome in result.outcomes:
        if outcome.status == "executed" and outcome.tool != "page_on_call":
            with st.expander(outcome.tool):
                st.json(outcome.result)
    if result.pending_actions:
        st.subheader("Mock paging and approvals")
        for action in result.pending_actions:
            pending_page(review, action)
    other = [item for item in result.outcomes if item.status in {"blocked", "failed", "duplicate"}]
    if other:
        st.subheader("Blocked, failed or duplicate requests")
        for item in other:
            st.text(f"{item.tool} · {item.status.value} · {item.reason}")


def audit_trace(review):
    result = review["result"]
    audit = review["workflow"].audit
    path = audit.path_for(result.incident_id)
    if path != Path(result.audit_path):
        st.error("The current result does not match its audit trace.")
        return
    try:
        trace = audit.read(result.incident_id)
        events = [AuditEvent.model_validate_json(line) for line in trace.splitlines()]
        if any(event.incident_id != result.incident_id for event in events):
            raise ValueError("The trace refers to another incident")
    except (OSError, ValueError):
        st.error("The current audit trace could not be read.")
        return
    st.header("Audit trace")
    st.caption("Local, inspectable JSONL. A person with filesystem access can alter it.")
    with st.expander("Chronological execution trace"):
        for event in events:
            st.caption(f"{event.timestamp.isoformat()} · {event.event.replace('_', ' ')}")
            st.json(event.details, expanded=False)
    terminal = {item.action_id for item in review["attempts"] if item.status in {"executed", "failed", "duplicate"}}
    export = result.model_copy(update={
        "outcomes": (*result.outcomes, *review["attempts"]),
        "pending_actions": tuple(action for action in result.pending_actions if action.action_id not in terminal),
    })
    left, right = st.columns(2)
    left.download_button("Download audit JSONL", data=trace, file_name=f"{result.incident_id}.jsonl",
                         mime="application/x-ndjson")
    right.download_button("Download result JSON", data=export.model_dump_json(indent=2),
                          file_name=f"{result.incident_id}.json", mime="application/json")


st.set_page_config(page_title="TriageGuard AI", layout="wide")
st.title("TriageGuard AI — Evidence-grounded incident triage")
st.info("Synthetic data and mock tools only. All service snapshots, deployment records and pages are simulated.")
intake()
if review := st.session_state.get("review"):
    assessment(review["result"])
    investigation(review["result"])
    actions(review)
    audit_trace(review)
