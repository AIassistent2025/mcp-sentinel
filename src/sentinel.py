"""MCP Sentinel — the core governance middleware that ties everything together."""

import time

from src.policy import PolicyEngine
from src.scanner import scan_tool_call, scan_tool_result, has_critical
from src.logger import AuditLogger
from src.rate_limiter import RateLimiter


class Sentinel:
    """AI Governance Middleware for MCP tool calls.

    Validates every tool call against:
    1. Security policies (dangerous commands, exfiltration)
    2. PII scanning (SSN, credit cards, API keys)
    3. Rate limiting (flood protection)

    Logs everything to an append-only audit trail.
    """

    def __init__(
        self,
        policy_path: str | None = None,
        log_file: str | None = None,
        block_on_pii: bool = True,
        rate_limit: bool = True,
    ):
        self.policy = PolicyEngine(policy_path)
        self.logger = AuditLogger(log_file)
        self.rate_limiter = RateLimiter() if rate_limit else None
        self.block_on_pii = block_on_pii

    def validate_call(self, tool_name: str, arguments: dict) -> dict:
        """Validate a tool call before execution.

        Returns:
            {
                "allowed": bool,
                "decision": "ALLOW" | "BLOCK" | "FLAG",
                "violations": [...],
                "pii_findings": [...],
                "rate_limit": {...} | None,
            }
        """
        # 1. Rate limit check
        rate_info = None
        if self.rate_limiter:
            rate_info = self.rate_limiter.check()
            if not rate_info["allowed"]:
                result = {
                    "allowed": False,
                    "decision": "BLOCK",
                    "reason": "Rate limit exceeded",
                    "violations": [],
                    "pii_findings": [],
                    "rate_limit": rate_info,
                }
                self.logger.log(tool_name, arguments, "BLOCK")
                return result

        # 2. Policy check
        violations = self.policy.evaluate(tool_name, arguments)
        should_block = self.policy.should_block(violations)

        # 3. PII scan on arguments
        pii_findings = scan_tool_call(tool_name, arguments)
        pii_block = self.block_on_pii and has_critical(pii_findings)

        # Decision
        if should_block or pii_block:
            decision = "BLOCK"
            allowed = False
        elif violations or pii_findings:
            decision = "FLAG"
            allowed = True
        else:
            decision = "ALLOW"
            allowed = True

        # Record rate limit
        if self.rate_limiter:
            self.rate_limiter.record()

        # Log
        self.logger.log(
            tool_name, arguments, decision,
            violations=violations,
            pii_findings=pii_findings,
        )

        return {
            "allowed": allowed,
            "decision": decision,
            "violations": violations,
            "pii_findings": pii_findings,
            "rate_limit": rate_info,
        }

    def validate_result(self, tool_name: str, result: str) -> dict:
        """Validate a tool result after execution (check for PII leakage).

        Returns:
            {"pii_findings": [...], "has_critical": bool}
        """
        findings = scan_tool_result(result)

        if findings:
            self.logger.log(
                tool_name, {}, "FLAG",
                result_pii=findings,
            )

        return {
            "pii_findings": findings,
            "has_critical": has_critical(findings),
        }

    def get_stats(self) -> dict:
        """Get audit statistics."""
        return self.logger.get_stats()

    def get_logs(self, limit: int = 100) -> list[dict]:
        """Get recent audit log entries."""
        return self.logger.get_logs(limit)

    def get_rules(self) -> list[dict]:
        """Get loaded policy rules summary."""
        return self.policy.get_rules_summary()
