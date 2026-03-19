"""Configuration for MCP Sentinel."""

from pathlib import Path

# Audit log
LOG_DIR = Path("logs")
LOG_FILE = LOG_DIR / "audit.jsonl"

# Rate limiting
RATE_LIMIT_WINDOW = 60  # seconds
RATE_LIMIT_MAX_CALLS = 30  # max tool calls per window

# Default policy file
DEFAULT_POLICY_FILE = "policy.yaml"
