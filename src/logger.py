"""Audit logger — logs every tool call with decision, violations, and PII findings."""

import json
from datetime import datetime, timezone
from pathlib import Path

from src.config import LOG_DIR, LOG_FILE


class AuditLogger:
    """Append-only JSONL audit log for tool calls."""

    def __init__(self, log_file: str | Path | None = None):
        self.log_file = Path(log_file) if log_file else LOG_FILE
        self.log_file.parent.mkdir(parents=True, exist_ok=True)

    def log(
        self,
        tool_name: str,
        arguments: dict,
        decision: str,
        violations: list[dict] | None = None,
        pii_findings: list[dict] | None = None,
        result_pii: list[dict] | None = None,
        duration_ms: float | None = None,
    ) -> dict:
        """Log a tool call event.

        Args:
            tool_name: Name of the MCP tool.
            arguments: Tool call arguments.
            decision: ALLOW, BLOCK, or FLAG.
            violations: Policy violations found.
            pii_findings: PII detected in arguments.
            result_pii: PII detected in result.
            duration_ms: Tool execution time in milliseconds.
        """
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": tool_name,
            "arguments": self._sanitize_args(arguments),
            "decision": decision,
            "violations": violations or [],
            "pii_in_args": pii_findings or [],
            "pii_in_result": result_pii or [],
            "duration_ms": duration_ms,
        }

        with open(self.log_file, "a") as f:
            f.write(json.dumps(entry) + "\n")

        return entry

    def get_logs(self, limit: int = 100) -> list[dict]:
        """Read the most recent log entries."""
        if not self.log_file.exists():
            return []

        entries = []
        with open(self.log_file) as f:
            for line in f:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))

        return entries[-limit:]

    def get_stats(self) -> dict:
        """Get aggregated statistics from the audit log."""
        entries = self.get_logs(limit=10000)

        if not entries:
            return {
                "total_calls": 0,
                "allowed": 0,
                "blocked": 0,
                "flagged": 0,
                "pii_detections": 0,
                "tools_used": {},
            }

        tools_used = {}
        blocked = 0
        flagged = 0
        allowed = 0
        pii_count = 0

        for entry in entries:
            tool = entry.get("tool", "unknown")
            tools_used[tool] = tools_used.get(tool, 0) + 1

            decision = entry.get("decision", "ALLOW")
            if decision == "BLOCK":
                blocked += 1
            elif decision == "FLAG":
                flagged += 1
            else:
                allowed += 1

            pii_count += len(entry.get("pii_in_args", []))
            pii_count += len(entry.get("pii_in_result", []))

        return {
            "total_calls": len(entries),
            "allowed": allowed,
            "blocked": blocked,
            "flagged": flagged,
            "pii_detections": pii_count,
            "tools_used": tools_used,
        }

    def clear(self) -> None:
        """Clear the audit log."""
        if self.log_file.exists():
            self.log_file.unlink()

    @staticmethod
    def _sanitize_args(arguments: dict) -> dict:
        """Truncate long argument values for storage."""
        sanitized = {}
        for key, value in arguments.items():
            s = str(value)
            sanitized[key] = s[:500] + "..." if len(s) > 500 else s
        return sanitized
