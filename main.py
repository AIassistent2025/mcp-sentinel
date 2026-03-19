"""MCP Sentinel — CLI entry point."""

import argparse
import json
import sys

from src.sentinel import Sentinel


def cmd_validate(args):
    """Validate a tool call against policies."""
    sentinel = Sentinel(policy_path=args.policy)

    try:
        arguments = json.loads(args.arguments)
    except json.JSONDecodeError:
        print(f"Error: Invalid JSON arguments: {args.arguments}")
        sys.exit(1)

    result = sentinel.validate_call(args.tool, arguments)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        icon = "ALLOWED" if result["allowed"] else "BLOCKED"
        print(f"\n  [{result['decision']}] {args.tool} — {icon}")

        if result["violations"]:
            print(f"\n  Policy violations ({len(result['violations'])}):")
            for v in result["violations"]:
                print(f"    - [{v['severity']}] {v['rule']}: {v['description']}")

        if result["pii_findings"]:
            print(f"\n  PII detected ({len(result['pii_findings'])}):")
            for f in result["pii_findings"]:
                print(f"    - [{f['severity']}] {f['type']}: {f['count']} found")


def cmd_scan(args):
    """Scan text for PII."""
    from src.scanner import scan_text

    if args.file:
        text = open(args.file).read()
    else:
        text = args.text

    findings = scan_text(text)

    if not findings:
        print("No PII detected.")
        return

    print(f"\n  PII findings ({sum(f['count'] for f in findings)} total):\n")
    for f in findings:
        print(f"  [{f['severity']}] {f['type']}: {f['count']} — samples: {', '.join(f['masked'])}")


def cmd_logs(args):
    """Show audit log."""
    sentinel = Sentinel()
    entries = sentinel.get_logs(limit=args.limit)

    if not entries:
        print("No audit log entries.")
        return

    if args.json:
        print(json.dumps(entries, indent=2))
    else:
        for e in entries:
            ts = e["timestamp"][:19]
            print(f"  {ts}  [{e['decision']}]  {e['tool']}  violations={len(e.get('violations', []))}")


def cmd_stats(args):
    """Show audit statistics."""
    sentinel = Sentinel()
    stats = sentinel.get_stats()

    if args.json:
        print(json.dumps(stats, indent=2))
    else:
        print(f"\n  Audit Statistics")
        print(f"  ────────────────")
        print(f"  Total calls:     {stats['total_calls']}")
        print(f"  Allowed:         {stats['allowed']}")
        print(f"  Blocked:         {stats['blocked']}")
        print(f"  Flagged:         {stats['flagged']}")
        print(f"  PII detections:  {stats['pii_detections']}")
        if stats['tools_used']:
            print(f"\n  Tools used:")
            for tool, count in sorted(stats['tools_used'].items(), key=lambda x: -x[1]):
                print(f"    {tool}: {count}")


def cmd_rules(args):
    """Show loaded policy rules."""
    sentinel = Sentinel(policy_path=args.policy)
    rules = sentinel.get_rules()

    for r in rules:
        print(f"  [{r['severity']}] {r['action']}  {r['name']}: {r['description']}")


def main():
    parser = argparse.ArgumentParser(description="MCP Sentinel — AI Governance Middleware")
    sub = parser.add_subparsers(dest="command", required=True)

    # validate
    p = sub.add_parser("validate", help="Validate a tool call against policies")
    p.add_argument("tool", help="Tool name")
    p.add_argument("arguments", help='Tool arguments as JSON (e.g. \'{"command": "ls -la"}\')')
    p.add_argument("--policy", help="Path to policy YAML file")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.set_defaults(func=cmd_validate)

    # scan
    p = sub.add_parser("scan", help="Scan text for PII")
    p.add_argument("--text", help="Text to scan")
    p.add_argument("--file", help="File to scan")
    p.set_defaults(func=cmd_scan)

    # logs
    p = sub.add_parser("logs", help="Show audit log")
    p.add_argument("--limit", type=int, default=20, help="Number of entries")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_logs)

    # stats
    p = sub.add_parser("stats", help="Show audit statistics")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_stats)

    # rules
    p = sub.add_parser("rules", help="Show loaded policy rules")
    p.add_argument("--policy", help="Path to policy YAML file")
    p.set_defaults(func=cmd_rules)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
