# AI use

ChatGPT supported architecture, planning, prompt construction, and review of output from commands run independently by the human submitter. Codex implemented the backend, Streamlit workspace, tests, evaluation runner, and documentation, and applied fixes after verification.

The human independently ran the CLI and, with AI-assisted review, identified the privacy regression where the deterministic fallback missed cross-account invoice exposure. That finding became a failing regression test before the detector was changed. Codex ran the automated checks, launched the local server for a smoke test, and recorded the evaluation results.

The runtime Ollama model was `qwen2.5:1.5b`. It proposed structured triage recommendations from the report and retrieved synthetic evidence. Deterministic application code handled protected-risk floors, citation checks, authorization, and mock execution. The evaluation distinguishes accepted model responses from fallback and uses injected providers to simulate timeout, malformed output, and instruction-following failures.

The submitter still needs to review the implementation and evaluation record, check the submission requirements, and update the time estimate. Generated code has received automated verification and targeted inspection during implementation.

**Approximate time spent** · Approximately 2 hours, including planning, environment setup, AI-assisted implementation, regression fixes, evaluation, documentation and final verification.
