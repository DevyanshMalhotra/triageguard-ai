# TriageGuard AI

TriageGuard is an evidence-grounded incident investigation workspace for on-call engineers and incident leads. It triages reported symptoms, retrieves synthetic evidence, runs local diagnostic mocks, and shows the operator which decisions need review or approval.

## Install and run

Use Python 3.11 or later from a shell in the repository root. The assessment was verified using Python 3.12.3. Activate the existing assessment environment or create a fresh one.

```bash
# Existing assessment environment
source ~/.venvs/triageguard-ai/bin/activate

# Fresh environment, as an alternative
python3 -m venv .venv
source .venv/bin/activate

python -m pip install -e ".[dev,ui]"
python -m pip check
```

For local inference, install Ollama from its distribution for your OS, start the Ollama app or run `ollama serve` if it is running as a CLI-only install, and download the model in a second terminal.

```bash
ollama pull qwen2.5:1.5b
curl -fsS http://127.0.0.1:11434/api/version
```

The deterministic provider works offline after the Python dependencies are installed. It uses the same evidence, policy and approval paths. The Ollama provider uses only the local loopback API. The CLI exposes `--timeout`, `--context-tokens` and `--max-tokens`.

### Streamlit workspace

```bash
python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

Open `http://127.0.0.1:8501`. Select **Possible cross-account invoice exposure**, click **Load sample**, choose a provider, then click **Run triage**. Inspect the risk flags, original evidence records, mock health output and audit timeline.

After updating the code, start a fresh Streamlit server or restart the existing one, then run triage again. Previously downloaded JSON and JSONL files remain historical snapshots.

To demonstrate the approval boundary, review the pending page's incident ID, action ID, service, severity and mock responder. Explicitly check the confirmation box and click **Grant approval**. Click **Execute mock page** as a separate step. The receipt and audit trace show the simulated effect. The UI keeps the current incident and approval state across reruns. An unknown or unmapped service needs clarification before a page can be queued.

### CLI

The CLI outputs structured result JSON with the associated audit path. It displays pending actions and exits. Use Streamlit for interactive approval.

The result distinguishes the unverified report, hypotheses, and mock observations sourced from retrieved records. The workflow supplies category-specific uncertainty, investigation questions, and next steps. Protected incidents carry `protected_impact: "suspected"`. `provider.used` identifies the recommendation source, while `provider.content_mode` and `provider.supplemented_fields` identify completed provider output, deterministic mode, or full fallback. The result export includes the original report. The corresponding audit records the provenance, finding and question counts, and evidence IDs used for observations.

```bash
python -m triageguard \
  --report "Customers can view invoices belonging to other accounts after today's deployment." \
  --service payments --provider fallback

python -m triageguard \
  --report "Customers can view invoices belonging to other accounts after today's deployment." \
  --service payments --provider ollama --model qwen2.5:1.5b

python -m triageguard \
  --report "Checkout gateway timeouts increased after the new payments deployment in eu-west." \
  --service payments --provider fallback
```

Supported service slugs are `authentication`, `payments`, `orders`, `notifications` and `customer-profiles`. Omitting `--service` uses `unknown`.

## Architecture and repository

```text
validated intake → protected-risk heuristics → bounded evidence retrieval
                 → provider recommendation → citation and policy checks
                 → mock diagnostics / pending approval → result and JSONL trace
```

- [app.py](app.py) contains the Streamlit workspace, approval interactions and downloads.
- [triageguard/workflow.py](triageguard/workflow.py) assembles risk, retrieval, provider validation and workflow-owned actions.
- [triageguard/risk.py](triageguard/risk.py) and [retrieval.py](triageguard/retrieval.py) implement escalation heuristics and source ranking. The six-record provider context prioritizes protected runbooks and reserves current operational evidence when available.
- [triageguard/policy.py](triageguard/policy.py) and [tools.py](triageguard/tools.py) authorize exact action parameters and dispatch local mocks. [triageguard/data](triageguard/data) contains the fictional fixtures.
- [evals](evals) contains executable cases and generated results. [tests](tests) contains backend and Streamlit interaction tests.
- [Design note](docs/design-note.md) and [AI-use note](docs/ai-use.md) document implementation decisions and human review.

## Verification

```bash
python -m pytest -q
python -m pytest -q tests/test_app.py
python -m evals.run --provider fallback
python -m evals.run --provider ollama --model qwen2.5:1.5b
git diff --check
git status --short
```

Verification on Python 3.12.3 passed 112 pytest tests, including four Streamlit AppTests. The fallback evaluation passed all 12 case IDs across 15 executions, including an injected privacy recommendation that repeated the report and omitted findings and missing information. The latest live Ollama run passed all four representative cases without fallback. The evaluation checks category-specific uncertainty, actionable missing information, evidence-backed observations, and agreement between result and audit metadata. The Ollama command fails a case if the workflow falls back. [Generated evaluation report](evals/results.md) and [machine-readable measurements](evals/results.json) retain previous runs, including observed model overflagging. The audit references point into `artifacts/runtime/`, a local ignored directory.

A fresh Streamlit server also served both downloads for the live Ollama invoice case. The exported result and audit agreed on suspected impact, three findings, one missing-information item, and pending paging approval.

## Limitations

Risk detection remains heuristic and can miss paraphrases or overreact to speculative or negated wording. The model can misclassify ambiguous symptoms. The deterministic boundary keeps any detected protected risk and applies the appropriate severity floor. Current observations describe synthetic snapshots. Procedural and historical records provide context, and deployment timing alone cannot establish cause. Citation checks validate retrieved membership and source type. An operator must assess semantic support.

Approvals expire after five minutes by default and are single-use. The backend binds approvals to canonical validated parameters and serializes execution within one process. Browser reloads, process restarts, and separate sessions can lose or isolate workflow state. The mock tools have no production integration. Local audit JSONL is inspectable and can be modified by a person with filesystem access.

**Approximate time spent** · Approximately 2 hours, including planning, environment setup, AI-assisted implementation, regression fixes, evaluation, documentation and final verification.
