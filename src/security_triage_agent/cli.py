from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from security_triage_agent import __version__
from security_triage_agent.agent import TriageAgent
from security_triage_agent.policy import AuditLog, apply_approvals
from security_triage_agent.report import render_json, render_markdown, render_text
from security_triage_agent.rules import default_rules, detect
from security_triage_agent.store import EventStore, EventStoreError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="triage-agent",
        description="Read-only security triage agent with approval-gated actions.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="Triage one or more JSONL event files")
    run_cmd.add_argument("events", nargs="+", help="One or more JSONL event files")
    run_cmd.add_argument(
        "--format",
        choices=["text", "markdown", "json"],
        default="text",
        help="Output format (default: text)",
    )
    run_cmd.add_argument(
        "--approve-all",
        action="store_true",
        help="Approve every proposed action (execution is simulated)",
    )
    run_cmd.add_argument(
        "--approve",
        default="",
        help="Comma-separated action ids to approve (execution is simulated)",
    )
    run_cmd.add_argument(
        "--audit-out",
        default="audit/triage.jsonl",
        help="Audit JSONL path (default: audit/triage.jsonl)",
    )
    run_cmd.add_argument("--no-audit", action="store_true", help="Do not write an audit file")

    rules_cmd = sub.add_parser("rules", help="List detection rules")
    rules_cmd.add_argument("--format", choices=["text", "json"], default="text")

    eval_cmd = sub.add_parser("eval", help="Compare detected findings with an expected file")
    eval_cmd.add_argument("events", help="JSONL event file")
    eval_cmd.add_argument("expected", help="JSON file with expected findings")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            return _cmd_run(args)
        if args.command == "rules":
            return _cmd_rules(args)
        if args.command == "eval":
            return _cmd_eval(args)
    except EventStoreError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    parser.print_help()
    return 2


def _cmd_run(args: argparse.Namespace) -> int:
    store = EventStore.from_jsonl(args.events)
    audit = AuditLog(path=None if args.no_audit else Path(args.audit_out))
    audit.record(
        "run_started",
        {"event_count": len(store.all()), "event_files": [str(path) for path in args.events]},
    )

    run = TriageAgent(store).run()
    for incident in run.incidents:
        audit.record("finding", incident.finding.to_dict())

    approve_ids = {value.strip() for value in args.approve.split(",") if value.strip()}
    results = apply_approvals(
        run,
        approve_all=args.approve_all,
        approve_ids=approve_ids,
        audit=audit,
    )
    audit.record(
        "run_completed",
        {
            "incidents": len(run.incidents),
            "actions": len(run.actions),
            "executed": len(results),
            "simulated": True,
        },
    )
    audit_path = audit.write()

    if args.format == "json":
        print(render_json(run))
    elif args.format == "markdown":
        print(render_markdown(run))
    else:
        print(render_text(run))

    if audit_path is not None:
        print(f"\naudit: {audit_path}", file=sys.stderr)
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = [
        {
            "rule_id": rule.rule_id,
            "name": rule.name,
            "severity": rule.severity,
            "description": rule.description,
        }
        for rule in default_rules()
    ]
    if args.format == "json":
        print(json.dumps(rules, indent=2, ensure_ascii=False))
    else:
        for rule in rules:
            print(f"{rule['rule_id']:<28} {rule['severity']:<9} {rule['description']}")
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    store = EventStore.from_jsonl([args.events])
    actual = {(finding.rule_id, finding.actor, finding.source_ip) for finding in detect(store)}
    expected_payload = json.loads(Path(args.expected).read_text(encoding="utf-8"))
    if not isinstance(expected_payload, list):
        print("error: expected file must contain a JSON list", file=sys.stderr)
        return 2
    expected = {
        (str(item["rule_id"]), str(item["actor"]), str(item["source_ip"]))
        for item in expected_payload
    }

    true_positive = actual & expected
    false_positive = actual - expected
    false_negative = expected - actual
    precision = len(true_positive) / len(actual) if actual else 1.0
    recall = len(true_positive) / len(expected) if expected else 1.0

    print(f"expected: {len(expected)}")
    print(f"detected: {len(actual)}")
    print(f"true positives: {len(true_positive)}")
    print(f"false positives: {len(false_positive)}")
    print(f"false negatives: {len(false_negative)}")
    print(f"precision: {precision:.2f}")
    print(f"recall: {recall:.2f}")
    for item in sorted(false_positive):
        print(f"  false positive: {item}")
    for item in sorted(false_negative):
        print(f"  false negative: {item}")
    return 0 if not false_positive and not false_negative else 1
