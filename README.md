# MCP Sentinel

**AI Governance Middleware** — validates every tool call from AI agents, blocks dangerous operations, filters PII, and maintains a complete audit trail.

Security layer between AI (Claude, GPT, etc.) and MCP servers.

---

## What It Does

Every time an AI agent calls a tool via MCP, Sentinel intercepts and checks:

1. **Policy Rules** — is this a dangerous command? (`rm -rf`, `DROP TABLE`, `curl POST`)
2. **PII Scanner** — does the request or response contain sensitive data? (SSN, credit cards, API keys)
3. **Rate Limiter** — is the agent flooding with requests?
4. **Audit Log** — every call is logged with decision, violations, and timestamps

---

## Architecture

```mermaid
sequenceDiagram
    participant AI as AI Agent
    participant S as Sentinel
    participant T as MCP Tool

    AI->>S: tool_call(name, args)
    S->>S: Policy check
    S->>S: PII scan (args)
    S->>S: Rate limit check

    alt BLOCKED
        S-->>AI: BLOCKED + reason
    else ALLOWED
        S->>T: Forward call
        T->>S: Result
        S->>S: PII scan (result)
        S->>S: Audit log
        S-->>AI: Result
    end
```

---

## Features

| Feature | Description |
|---|---|
| **Policy Engine** | YAML-based rules — block destructive commands, exfiltration, env access |
| **PII Scanner** | SSN, credit cards, emails, phones, IBAN, API keys |
| **Rate Limiter** | Sliding window — prevents tool call flooding |
| **Audit Logger** | Append-only JSONL log — every call with decision and findings |
| **Dashboard** | Streamlit UI — stats, log viewer, PII scanner, policy browser |
| **CLI** | `validate`, `scan`, `logs`, `stats`, `rules` commands |

---

## Setup

```bash
git clone https://github.com/AIassistent2025/mcp-sentinel.git
cd mcp-sentinel
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## Usage

### CLI

**Validate a tool call:**
```bash
python main.py validate run_command '{"command": "rm -rf /home"}'
# → [BLOCK] run_command — BLOCKED
#   [CRITICAL] block_destructive_shell

python main.py validate read_file '{"path": "/tmp/report.txt"}'
# → [ALLOW] read_file — ALLOWED
```

**Scan text for PII:**
```bash
python main.py scan --text "SSN: 123-45-6789, card: 4111-1111-1111-1111"
# → [CRITICAL] Social Security Number: 1
# → [CRITICAL] Credit Card Number: 1
```

**View audit log:**
```bash
python main.py logs
python main.py logs --json --limit 50
```

**View statistics:**
```bash
python main.py stats
```

**View policy rules:**
```bash
python main.py rules
```

### Streamlit Dashboard

```bash
streamlit run app.py
```

The dashboard provides:
- **Metrics** — total calls, blocked, flagged, PII detections
- **Audit log** — expandable entries with full details
- **PII Scanner** — paste any text to scan for sensitive data
- **Policy browser** — view all loaded security rules
- **Quick validate** — test tool calls from the sidebar

### Python API

```python
from src.sentinel import Sentinel

sentinel = Sentinel()

# Validate before executing
result = sentinel.validate_call("run_command", {"command": "ls -la"})
if result["allowed"]:
    # Safe to execute
    pass

# Check result for PII leakage
result = sentinel.validate_result("query_db", "User SSN: 123-45-6789")
if result["has_critical"]:
    # Redact or block response
    pass
```

---

## Policy Rules

Rules are defined in `policy.yaml` (or use built-in defaults):

```yaml
rules:
  - name: block_destructive_shell
    description: Block dangerous shell commands
    tool_pattern: ".*"
    arg_patterns:
      _any_:
        - '\brm\s+-rf\b'
        - '\bdrop\s+table\b'
    action: BLOCK
    severity: CRITICAL
```

### Built-in Rules

| Rule | Action | Severity | What it catches |
|---|---|---|---|
| `block_destructive_shell` | BLOCK | CRITICAL | `rm -rf`, `drop table`, `shutdown`, `chmod 777` |
| `block_network_exfiltration` | BLOCK | HIGH | `curl POST`, `scp`, `rsync`, `nc` |
| `flag_file_write` | FLAG | MEDIUM | Any tool with "write/create/save" in name |
| `block_env_access` | FLAG | HIGH | `.env`, `/etc/shadow`, `printenv` |

---

## PII Detection

| Type | Severity | Example |
|---|---|---|
| Social Security Number | CRITICAL | `123-45-6789` |
| Credit Card Number | CRITICAL | `4111-1111-1111-1111` |
| API Key / Token | CRITICAL | `sk-abc...`, `ghp_...` |
| Email Address | HIGH | `user@domain.com` |
| IBAN | HIGH | `DE89 3704 0044...` |
| Phone Number | MEDIUM | `(555) 123-4567` |

---

## Project Structure

```
mcp-sentinel/
├── src/
│   ├── __init__.py
│   ├── config.py          # Configuration constants
│   ├── sentinel.py        # Core middleware — ties everything together
│   ├── policy.py          # YAML policy engine with pattern matching
│   ├── scanner.py         # PII and sensitive data detection
│   ├── logger.py          # Append-only JSONL audit logger
│   └── rate_limiter.py    # Sliding window rate limiter
├── tests/
│   ├── __init__.py
│   └── test_core.py
├── logs/                  # Audit log directory
├── app.py                 # Streamlit dashboard
├── main.py                # CLI entry point
├── policy.yaml            # Customizable security rules
├── requirements.txt
└── .gitignore
```

---

## Running Tests

```bash
pytest tests/ -v
```

---

## Tech Stack

| Component | Technology |
|---|---|
| Policy Engine | YAML + regex pattern matching |
| PII Scanner | Compiled regex patterns |
| Rate Limiter | In-memory sliding window |
| Audit Log | Append-only JSONL |
| Dashboard | Streamlit |
| CLI | argparse |

**Zero external AI dependencies** — Sentinel itself requires no LLM, no API keys, no cloud services.

---

## License

MIT
