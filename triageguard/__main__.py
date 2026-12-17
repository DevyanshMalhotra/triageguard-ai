import argparse

from pydantic import ValidationError

from .providers import OllamaProvider
from .schemas import IncidentInput
from .workflow import TriageWorkflow


def main() -> None:
    parser = argparse.ArgumentParser(description="Triage an incident using fictional local fixtures.")
    parser.add_argument("--report", required=True)
    parser.add_argument("--service", default="unknown")
    parser.add_argument("--provider", choices=("fallback", "ollama"), default="fallback")
    parser.add_argument("--model", default="qwen2.5:1.5b")
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--context-tokens", type=int, default=4096)
    parser.add_argument("--max-tokens", type=int, default=700)
    options = parser.parse_args()
    try:
        incident = IncidentInput(report=options.report, service=options.service)
        provider = None
        if options.provider == "ollama":
            provider = OllamaProvider(options.model, options.timeout, options.context_tokens, options.max_tokens)
    except (ValidationError, ValueError) as exc:
        parser.error(exc.json(include_input=False) if isinstance(exc, ValidationError) else str(exc))
    result = TriageWorkflow(provider).run(incident)
    print(result.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
