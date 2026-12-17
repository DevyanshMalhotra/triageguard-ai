import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from uuid import UUID

from .schemas import AuditEvent


class AuditLog:
    """Events accept structured metadata from the workflow and policy."""

    def __init__(self, root: Path = Path("artifacts/runtime")):
        self.root = root.resolve()
        self._lock = Lock()

    def path_for(self, incident_id: UUID) -> Path:
        return self.root / f"{incident_id.hex}.jsonl"

    def read(self, incident_id: UUID) -> bytes:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with self._lock:
            fd = os.open(self.path_for(incident_id), flags)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise OSError("The incident trace is not a regular file")
                return stream.read()

    def record(self, incident_id: UUID, event: str, **details: object) -> None:
        entry = AuditEvent(timestamp=datetime.now(timezone.utc), incident_id=incident_id,
                           event=event, details=details)
        line = (entry.model_dump_json() + "\n").encode()
        with self._lock:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            mode = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self.path_for(incident_id), mode, 0o600)
            with os.fdopen(fd, "ab") as stream:
                stream.write(line)
