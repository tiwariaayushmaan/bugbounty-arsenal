"""
Append-only audit log. Every gateway decision (allow or deny) gets a line,
whether or not the caller goes on to act on it. This is the record you'd
want if you ever needed to prove what was and wasn't tested.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path


class AuditLogger:
    def __init__(self, log_path: str | Path):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def log(self, **fields) -> None:
        entry = {"timestamp": datetime.now(timezone.utc).isoformat()}
        entry.update(fields)
        line = json.dumps(entry, sort_keys=True)
        with self._lock:
            with self.log_path.open("a") as f:
                f.write(line + "\n")
