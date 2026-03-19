"""PII and sensitive data scanner for tool call arguments and results."""

import re


PII_PATTERNS = {
    "ssn": {
        "pattern": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "label": "Social Security Number",
        "severity": "CRITICAL",
    },
    "credit_card": {
        "pattern": re.compile(r"\b(?:\d{4}[\s-]?){3}\d{4}\b"),
        "label": "Credit Card Number",
        "severity": "CRITICAL",
    },
    "email": {
        "pattern": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
        "label": "Email Address",
        "severity": "HIGH",
    },
    "phone_us": {
        "pattern": re.compile(r"\b(?:\+1[\s-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b"),
        "label": "Phone Number",
        "severity": "MEDIUM",
    },
    "iban": {
        "pattern": re.compile(r"\b[A-Z]{2}\d{2}[\s]?[\dA-Z]{4}[\s]?(?:[\dA-Z]{4}[\s]?){2,7}[\dA-Z]{1,4}\b"),
        "label": "IBAN",
        "severity": "HIGH",
    },
    "api_key": {
        "pattern": re.compile(r"\b(?:sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36}|xox[bps]-[a-zA-Z0-9-]+)\b"),
        "label": "API Key / Token",
        "severity": "CRITICAL",
    },
}


def scan_text(text: str) -> list[dict]:
    """Scan text for PII and sensitive data.

    Returns a list of findings: [{"type": str, "severity": str, "count": int, "masked": [str]}]
    """
    findings = []

    for pii_type, config in PII_PATTERNS.items():
        matches = config["pattern"].findall(text)
        if matches:
            findings.append({
                "type": config["label"],
                "severity": config["severity"],
                "count": len(matches),
                "masked": [_mask(m) for m in matches[:3]],
            })

    return findings


def scan_tool_call(tool_name: str, arguments: dict) -> list[dict]:
    """Scan tool call arguments for PII."""
    text = f"{tool_name} " + " ".join(str(v) for v in arguments.values())
    return scan_text(text)


def scan_tool_result(result: str) -> list[dict]:
    """Scan tool result for PII leakage."""
    return scan_text(str(result))


def has_critical(findings: list[dict]) -> bool:
    """Check if any finding is CRITICAL severity."""
    return any(f["severity"] == "CRITICAL" for f in findings)


def _mask(value: str) -> str:
    """Mask a sensitive value, keeping first 2 and last 2 chars."""
    if len(value) <= 4:
        return "****"
    return value[:2] + "*" * (len(value) - 4) + value[-2:]
