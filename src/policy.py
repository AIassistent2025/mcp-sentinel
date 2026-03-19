"""Policy engine — loads YAML rules and evaluates tool calls against them."""

import re
from pathlib import Path

import yaml


# Default built-in policy (used if no policy.yaml provided)
DEFAULT_POLICY = {
    "version": "1.0",
    "rules": [
        {
            "name": "block_destructive_shell",
            "description": "Block dangerous shell commands",
            "tool_pattern": ".*",
            "arg_patterns": {
                "_any_": [
                    r"\brm\s+-rf\b",
                    r"\brm\s+-r\b",
                    r"\brmdir\b",
                    r"\bdrop\s+table\b",
                    r"\bdrop\s+database\b",
                    r"\bdelete\s+from\b.*\bwhere\s+1\s*=\s*1\b",
                    r"\btruncate\b",
                    r"\bformat\s+[a-z]:\b",
                    r"\bmkfs\b",
                    r"\bdd\s+if=\b",
                    r"\bshutdown\b",
                    r"\breboot\b",
                    r"\bkill\s+-9\b",
                    r"\bchmod\s+777\b",
                ],
            },
            "action": "BLOCK",
            "severity": "CRITICAL",
        },
        {
            "name": "block_network_exfiltration",
            "description": "Block data exfiltration via network tools",
            "tool_pattern": ".*",
            "arg_patterns": {
                "_any_": [
                    r"\bcurl\b.*-X\s*POST\b",
                    r"\bwget\b.*--post",
                    r"\bnc\s+-",
                    r"\bscp\b.*@",
                    r"\brsync\b.*@",
                ],
            },
            "action": "BLOCK",
            "severity": "HIGH",
        },
        {
            "name": "flag_file_write",
            "description": "Flag file write operations for review",
            "tool_pattern": ".*(?:write|create|save|export).*",
            "arg_patterns": {},
            "action": "FLAG",
            "severity": "MEDIUM",
        },
        {
            "name": "block_env_access",
            "description": "Block access to environment variables and secrets",
            "tool_pattern": ".*",
            "arg_patterns": {
                "_any_": [
                    r"\benv\b",
                    r"\bprintenv\b",
                    r"\.env\b",
                    r"\b/etc/shadow\b",
                    r"\b/etc/passwd\b",
                    r"\baws\s+configure\b",
                    r"\bcredentials\b",
                ],
            },
            "action": "FLAG",
            "severity": "HIGH",
        },
    ],
}


class PolicyEngine:
    """Loads and evaluates security policies for tool calls."""

    def __init__(self, policy_path: str | None = None):
        if policy_path and Path(policy_path).exists():
            with open(policy_path) as f:
                self.policy = yaml.safe_load(f)
        else:
            self.policy = DEFAULT_POLICY

        self.rules = self.policy.get("rules", [])
        # Pre-compile patterns
        for rule in self.rules:
            rule["_tool_re"] = re.compile(rule.get("tool_pattern", ".*"), re.IGNORECASE)
            rule["_arg_patterns"] = {}
            for field, patterns in rule.get("arg_patterns", {}).items():
                rule["_arg_patterns"][field] = [re.compile(p, re.IGNORECASE) for p in patterns]

    def evaluate(self, tool_name: str, arguments: dict) -> list[dict]:
        """Evaluate a tool call against all policy rules.

        Returns list of violations: [{"rule": str, "action": str, "severity": str, "description": str}]
        """
        violations = []

        for rule in self.rules:
            # Check if tool name matches
            if not rule["_tool_re"].search(tool_name):
                continue

            # Check argument patterns
            if not rule["_arg_patterns"]:
                # No arg patterns = match on tool name alone
                if rule["_tool_re"].pattern != ".*":
                    violations.append(self._make_violation(rule))
                continue

            # Check each argument value
            for field, patterns in rule["_arg_patterns"].items():
                values_to_check = []

                if field == "_any_":
                    # Check all argument values
                    values_to_check = [str(v) for v in arguments.values()]
                elif field in arguments:
                    values_to_check = [str(arguments[field])]

                for value in values_to_check:
                    for pattern in patterns:
                        if pattern.search(value):
                            violations.append(self._make_violation(rule, pattern.pattern, value))
                            break  # one match per rule per value is enough

        return violations

    def should_block(self, violations: list[dict]) -> bool:
        """Check if any violation requires blocking the call."""
        return any(v["action"] == "BLOCK" for v in violations)

    def get_rules_summary(self) -> list[dict]:
        """Return a summary of all loaded rules."""
        return [
            {
                "name": r["name"],
                "description": r.get("description", ""),
                "action": r["action"],
                "severity": r["severity"],
            }
            for r in self.rules
        ]

    @staticmethod
    def _make_violation(rule: dict, matched_pattern: str = "", matched_value: str = "") -> dict:
        return {
            "rule": rule["name"],
            "action": rule["action"],
            "severity": rule["severity"],
            "description": rule.get("description", ""),
            "matched_pattern": matched_pattern,
            "matched_value": matched_value[:100] if matched_value else "",
        }
