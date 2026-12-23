"""Thread-safe log of real DNS exchanges, and the timeline derived from it."""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from .result_model import AnalysisResult, QueryLogEntry, Status

log = logging.getLogger("dnsmapper.query")


class QueryLogger:
    """Collects one entry per packet attempt. Never contains conceptual steps."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: list[QueryLogEntry] = []

    def start(self, **fields: Any) -> QueryLogEntry:
        """Record that a query is being sent now."""
        with self._lock:
            entry = QueryLogEntry(
                seq=len(self._entries) + 1,
                started_at=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                **fields,
            )
            self._entries.append(entry)
        return entry

    @staticmethod
    def finish(entry: QueryLogEntry, seconds: float, **fields: Any) -> None:
        """Record the outcome of a query."""
        begun = datetime.fromisoformat(entry.started_at)
        entry.duration_ms = round(seconds * 1000, 1)
        entry.completed_at = (begun + timedelta(seconds=seconds)).isoformat(timespec="milliseconds")
        for key, value in fields.items():
            setattr(entry, key, value)
        log.debug("%s %s @%s -> %s (%.0f ms)", entry.qtype, entry.qname, entry.server_ip,
                  entry.status, entry.duration_ms)

    @property
    def entries(self) -> list[QueryLogEntry]:
        with self._lock:
            return list(self._entries)


def build_timeline(result: AnalysisResult) -> list[dict[str, Any]]:
    """Chronological sent/received events for the resolution path.

    Every row comes from a logged exchange, except the validation row and the final
    summary row, which describe what this application itself did.
    """
    rows: list[dict[str, Any]] = [{
        "time": result.timestamp, "component": "DNS Mapper", "query": "Domain syntax validation",
        "result": "Valid" if result.validation.valid else f"Rejected ({result.validation.error_code})",
        "ok": result.validation.valid,
    }]
    good = {Status.SUCCESS.value}
    for e in result.query_log:
        if e.purpose not in {"recursive", "trace"}:
            continue
        sender = "Client" if e.purpose == "recursive" else "Iterative tracer"
        question = f"{e.qtype} {e.qname}"
        target = f"{e.server_name} ({e.server_ip})" if e.server_name != e.server_ip else e.server_ip
        retry = f", attempt {e.attempt}/{e.max_attempts}" if e.attempt > 1 else ""
        rows.append({"time": e.started_at, "component": sender, "query": question,
                     "result": f"Sent to {target}{retry}", "ok": None})
        silent = e.status in {Status.TIMEOUT.value, Status.NETWORK_ERROR.value}
        rows.append({
            "time": e.completed_at, "component": sender if silent else e.component, "query": question,
            "result": (f"No response within {e.timeout_s:g} s" if e.status == Status.TIMEOUT.value
                       else e.detail or e.status),
            "ok": e.status in good,
        })
    rows.sort(key=lambda r: r["time"])
    rows.append({"time": result.completed_at, "component": "Client", "query": "Final result",
                 "result": result.resolution_status, "ok": result.succeeded})
    return rows
