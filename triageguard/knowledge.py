from dataclasses import dataclass
from importlib.resources import files

from pydantic import TypeAdapter

from .schemas import Evidence, EvidenceKind


SOURCES = {
    "runbooks.json": EvidenceKind.RUNBOOK,
    "prior_incidents.json": EvidenceKind.HISTORY,
    "service_health.json": EvidenceKind.HEALTH,
    "deployments.json": EvidenceKind.DEPLOYMENT,
}
EVIDENCE_LIST = TypeAdapter(tuple[Evidence, ...])


@dataclass(frozen=True)
class KnowledgeBase:
    records: tuple[Evidence, ...]

    @classmethod
    def load(cls) -> "KnowledgeBase":
        root = files("triageguard.data")
        records = []
        seen = set()
        for filename, kind in SOURCES.items():
            source = EVIDENCE_LIST.validate_json(root.joinpath(filename).read_bytes())
            if not source:
                raise ValueError(f"Empty evidence source: {filename}")
            for record in source:
                if record.id in seen or record.kind != kind:
                    raise ValueError(f"Duplicate ID or wrong evidence kind: {record.id}")
                if (record.status is not None) != (kind == EvidenceKind.HEALTH):
                    raise ValueError(f"Invalid health status metadata: {record.id}")
                if (record.recorded_at is not None) != (kind != EvidenceKind.RUNBOOK):
                    raise ValueError(f"Invalid evidence timestamp metadata: {record.id}")
                seen.add(record.id)
                records.append(record)
        return cls(tuple(records))
