"""Structured JSONL audit logger for security decisions without raw secret leakage."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any, Optional


class AuditLogger:
    """Thread-safe security event recorder."""

    def __init__(self, log_path: Optional[str | Path] = None) -> None:
        self.log_path = Path(log_path) if log_path else None
        self._lock = threading.Lock()
        self._events: list[dict[str, Any]] = []

    def record(self, decision_dict: dict[str, Any], *, session_id: Optional[str] = None, input_text: str = "") -> dict[str, Any]:
        """Record a sanitized security event."""
        event = {
            "timestamp": round(time.time(), 3),
            "session_id": session_id or "anonymous",
            "input_sha256": hashlib.sha256(input_text.encode("utf-8", errors="ignore")).hexdigest()[:16] if input_text else None,
            **decision_dict,
        }
        with self._lock:
            self._events.append(event)
            if self.log_path:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        return event

    def summary(self) -> dict[str, Any]:
        """Return aggregate telemetry counts across recorded events."""
        with self._lock:
            total = len(self._events)
            blocked = sum(1 for e in self._events if not e.get("allowed", True))
            redacted = sum(1 for e in self._events if e.get("action") == "redact")
            avg_ms = (
                sum(float(e.get("latency_ms", 0.0)) for e in self._events) / total
                if total
                else 0.0
            )
            return {
                "total_events": total,
                "blocked": blocked,
                "redacted": redacted,
                "allowed": total - blocked,
                "avg_latency_ms": round(avg_ms, 3),
            }

    @property
    def events(self) -> list[dict[str, Any]]:
        """Return a shallow copy of recorded audit events."""
        with self._lock:
            return list(self._events)
