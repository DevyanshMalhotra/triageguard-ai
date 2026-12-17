import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest


APP = Path(__file__).resolve().parents[1] / "app.py"


def button(app, label):
    return next(widget for widget in app.button if widget.label == label)


def test_streamlit_privacy_review_and_explicit_approval(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = AppTest.from_file(str(APP), default_timeout=10).run()
    assert not app.exception
    assert app.title[0].value == "TriageGuard AI — Evidence-grounded incident triage"
    button(app, "Load sample").click().run()
    assert "invoices belonging to other accounts" in app.text_area[0].value
    assert "review" not in app.session_state

    button(app, "Run triage").click().run()
    assert not app.exception
    review = app.session_state["review"]
    result = review["result"]
    assert result.risk_flags == ("security_privacy",)
    assert result.pending_actions
    assert not any(widget.label == "Execute mock page" for widget in app.button)
    assert any("RB-SECURITY" in item.label for item in app.expander)
    assert any("Chronological execution trace" == item.label for item in app.expander)
    assert len(app.get("download_button")) == 2

    button(app, "Grant approval").click().run()
    assert any("Approval rejected" in item.value for item in app.error)
    assert not app.session_state["review"]["grants"]
    app.checkbox[0].check()
    button(app, "Grant approval").click().run()
    assert not app.exception
    assert app.session_state["review"]["grants"]
    assert not app.session_state["review"]["attempts"]
    assert any("Approval granted" in item.value for item in app.success)

    button(app, "Execute mock page").click().run()
    assert not app.exception
    assert any(item.value == "Mock page recorded" for item in app.success)
    assert not any(widget.label == "Execute mock page" for widget in app.button)
    app.run()
    assert app.session_state["review"]["result"].incident_id == result.incident_id
    assert len(app.session_state["review"]["attempts"]) == 1
    events = [json.loads(line) for line in Path(result.audit_path).read_text().splitlines()]
    assert sum(event["event"] == "approval_granted" for event in events) == 1
    assert sum(event["event"] == "tool_outcome" and event["details"]["tool"] == "page_on_call"
               and event["details"]["status"] == "executed" for event in events) == 1


def test_streamlit_shows_expired_approval_without_executing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = AppTest.from_file(str(APP), default_timeout=10).run()
    button(app, "Load sample").click().run()
    button(app, "Run triage").click().run()
    now = [datetime.now(timezone.utc)]
    app.session_state["review"]["workflow"].policy.clock = lambda: now[0]
    app.checkbox[0].check()
    button(app, "Grant approval").click().run()
    now[0] += timedelta(minutes=5)
    button(app, "Execute mock page").click().run()
    assert not app.exception
    assert any("approval_expired" in item.value for item in app.error)
    assert not any(item.value == "Mock page recorded" for item in app.success)
    assert button(app, "Grant approval")


def test_streamlit_labels_supplemented_investigation(tmp_path, monkeypatch, recommendation):
    from triageguard.providers import OllamaProvider

    def sparse_provider(self, incident, evidence, risks):
        return {**recommendation, "uncertainty": incident.report, "missing_information": [], "findings": []}

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(OllamaProvider, "recommend", sparse_provider)
    app = AppTest.from_file(str(APP), default_timeout=10).run()
    button(app, "Load sample").click().run()
    next(widget for widget in app.selectbox if widget.label == "Provider").select("ollama")
    button(app, "Run triage").click().run()

    assert not app.exception
    result = app.session_state["review"]["result"]
    assert result.provider.content_mode == "supplemented"
    assert any("Deterministic investigation guidance" in item.value for item in app.caption)
    assert any("Reported symptoms · unverified" in item.value for item in app.markdown)
    assert any("unauthorized disclosure" in item.value for item in app.text)
    assert any("access logs" in item.value for item in app.text)
    assert any("Mock snapshot" in item.value for item in app.text)


def test_downloads_complete_exact_sparse_privacy_result(tmp_path, monkeypatch, recommendation):
    from streamlit.delta_generator import DeltaGenerator

    from triageguard.providers import OllamaProvider

    report = "Customers can view invoices belonging to other accounts after today's deployment."
    sparse = {
        **recommendation, "category": "security_privacy", "severity": "SEV2",
        "risk_flags": ["security_privacy"], "uncertainty": report, "missing_information": [], "findings": [],
    }
    original_download = DeltaGenerator.download_button
    downloads = {}

    def capture_download(self, label, data, *args, **kwargs):
        downloads[label] = data
        return original_download(self, label, data, *args, **kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(OllamaProvider, "recommend", lambda *args: sparse)
    monkeypatch.setattr(DeltaGenerator, "download_button", capture_download)
    app = AppTest.from_file(str(APP), default_timeout=10).run()
    button(app, "Load sample").click().run()
    assert app.text_area[0].value == report
    next(widget for widget in app.selectbox if widget.label == "Provider").select("ollama")
    button(app, "Run triage").click().run()
    assert not app.exception

    result = json.loads(downloads["Download result JSON"])
    trace = [json.loads(line) for line in downloads["Download audit JSONL"].splitlines()]
    assert all(event["incident_id"] == result["incident_id"] for event in trace)
    assert result["reported_symptoms"] == report
    assert result["category"] == "security_privacy" and result["severity"] == "SEV2"
    assert result["uncertainty"] != report and "unconfirmed" in result["uncertainty"]
    assert any("access logs" in item for item in result["missing_information"])
    records = {hit["record"]["id"]: hit["record"] for hit in result["evidence"]}
    observations = [item for item in result["findings"] if item["kind"] == "observation"]
    assert observations and any(item["kind"] == "hypothesis" for item in result["findings"])
    for finding in observations:
        evidence_id, = finding["evidence_ids"]
        source = records[evidence_id]
        assert source["kind"] in {"current_mock_health", "current_mock_deployment"}
        assert finding["text"] == f"Mock snapshot: {source['text'][:580]}"
    assert result["provider"]["used"] == "ollama" and result["provider"]["content_mode"] == "supplemented"
    provider = next(event["details"] for event in trace if event["event"] == "provider")
    assert provider["supplemented_fields"] == result["provider"]["supplemented_fields"]
    assert result["protected_impact"] == "suspected"
    final = trace[-1]["details"]
    assert final["protected_impact"] == "suspected"
    assert final["finding_count"] == len(result["findings"])
    assert final["missing_information_count"] == len(result["missing_information"])
    assert set(final["observation_evidence_ids"]) == {item["evidence_ids"][0] for item in observations}
    assert {item["tool"]: item["status"] for item in result["outcomes"]} == {
        "get_service_health": "executed", "page_on_call": "pending_approval",
    }
