from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from security_triage_agent import __version__
from security_triage_agent.agent import TriageAgent
from security_triage_agent.config import ConfigError, load_config
from security_triage_agent.investigate import InvestigationError, investigate
from security_triage_agent.policy import AuditLog, apply_approvals, verify_audit
from security_triage_agent.report import (
    render_html,
    render_investigation_json,
    render_investigation_text,
    render_json,
    render_markdown,
    render_text,
)
from security_triage_agent.rules import default_rules, detect, effective_params, validate_config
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
        choices=["text", "markdown", "json", "html"],
        default="text",
        help="Output format (default: text)",
    )
    run_cmd.add_argument(
        "--output",
        default=None,
        help="Write the report to this path instead of stdout",
    )
    run_cmd.add_argument(
        "--config",
        default=None,
        help="TOML configuration file for correlation, rules, and suppressions",
    )
    run_cmd.add_argument(
        "--approve-all",
        action="store_true",
        help="Approve every non-critical action (execution is simulated)",
    )
    run_cmd.add_argument(
        "--approve-all-critical",
        action="store_true",
        help="Also approve critical-risk actions (execution is simulated)",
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
    run_cmd.add_argument(
        "--head-out",
        default=None,
        help="Write the audit chain head to this path for later truncation checks",
    )

    rules_cmd = sub.add_parser("rules", help="List detection rules")
    rules_cmd.add_argument("--format", choices=["text", "json"], default="text")
    rules_cmd.add_argument("--config", default=None, help="TOML configuration file")

    eval_cmd = sub.add_parser("eval", help="Compare detected findings with an expected file")
    eval_cmd.add_argument("events", help="JSONL event file")
    eval_cmd.add_argument("expected", help="JSON file with expected findings")
    eval_cmd.add_argument("--config", default=None, help="TOML configuration file")

    investigate_cmd = sub.add_parser(
        "investigate",
        help="Focus on one actor, source address, rule, or event",
    )
    investigate_cmd.add_argument("events", nargs="+", help="One or more JSONL event files")
    selectors = investigate_cmd.add_mutually_exclusive_group(required=True)
    selectors.add_argument("--actor", default=None, help="Actor to investigate")
    selectors.add_argument(
        "--ip",
        dest="source_ip",
        default=None,
        help="Source address to investigate",
    )
    selectors.add_argument("--rule", default=None, help="Detection rule id to investigate")
    selectors.add_argument("--event", default=None, help="Event id to investigate")
    investigate_cmd.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    investigate_cmd.add_argument("--config", default=None, help="TOML configuration file")
    investigate_cmd.add_argument(
        "--output",
        default=None,
        help="Write the investigation to this path instead of stdout",
    )

    audit_cmd = sub.add_parser("audit", help="Inspect audit logs")
    audit_sub = audit_cmd.add_subparsers(dest="audit_command", required=True)
    verify_cmd = audit_sub.add_parser("verify", help="Verify an audit hash chain")
    verify_cmd.add_argument("path", help="Audit JSONL path")
    head_group = verify_cmd.add_mutually_exclusive_group()
    head_group.add_argument(
        "--head-file",
        default=None,
        help="Compare the chain head with the head written by --head-out",
    )
    head_group.add_argument(
        "--expect-head",
        default=None,
        help="Compare the chain head with this hash",
    )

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
        if args.command == "investigate":
            return _cmd_investigate(args)
        if args.command == "audit":
            return _cmd_audit(args)
    except (EventStoreError, ConfigError, InvestigationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    parser.print_help()
    return 2


def _render(run, output_format: str) -> str:
    if output_format == "json":
        return render_json(run)
    if output_format == "markdown":
        return render_markdown(run)
    if output_format == "html":
        return render_html(run)
    return render_text(run)


def _cmd_run(args: argparse.Namespace) -> int:
    if args.no_audit and args.head_out:
        print("error: --head-out requires an audit file", file=sys.stderr)
        return 2
    config = load_config(args.config)
    validate_config(config)
    store = EventStore.from_jsonl(args.events)
    run = TriageAgent(store, config=config).run()

    audit = AuditLog(path=None if args.no_audit else Path(args.audit_out))
    audit.record(
        "run_started",
        {
            "run_id": run.run_id,
            "event_count": len(store.all()),
            "event_files": [str(path) for path in args.events],
            "config": config.to_dict(),
        },
    )
    for incident in run.incidents:
        audit.record(
            "incident",
            {
                "incident_id": incident.incident_id,
                "severity": incident.severity,
                "title": incident.title,
                "actor": incident.actor,
                "source_ip": incident.source_ip,
                "rule_ids": incident.rule_ids,
                "finding_count": len(incident.findings),
                "action_count": len(incident.actions),
            },
        )
        for finding in incident.findings:
            audit.record("finding", finding.to_dict())

    approve_ids = {value.strip() for value in args.approve.split(",") if value.strip()}
    results = apply_approvals(
        run,
        approve_all=args.approve_all,
        approve_all_critical=args.approve_all_critical,
        approve_ids=approve_ids,
        audit=audit,
    )
    audit.record(
        "run_completed",
        {
            "run_id": run.run_id,
            "incidents": len(run.incidents),
            "findings": len(run.findings),
            "actions": len(run.actions),
            "executed": len(results),
            "simulated": True,
            "audit_head": audit.head,
        },
    )
    audit_path = audit.write()
    if args.head_out:
        head_path = Path(args.head_out)
        head_path.parent.mkdir(parents=True, exist_ok=True)
        head_path.write_text(audit.head + "\n", encoding="utf-8")
        print(f"head: {head_path}", file=sys.stderr)

    report = _render(run, args.format)
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report + "\n", encoding="utf-8")
        print(f"report: {output_path}", file=sys.stderr)
    else:
        print(report)

    if audit_path is not None:
        print(f"audit: {audit_path}", file=sys.stderr)
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    rules = default_rules()
    validate_config(config, rules)
    payload = []
    for rule in rules:
        settings = config.settings_for(rule.rule_id)
        payload.append(
            {
                "rule_id": rule.rule_id,
                "name": rule.name,
                "severity": rule.severity,
                "description": rule.description,
                "enabled": settings.enabled,
                "params": effective_params(rule, config),
                "techniques": list(rule.techniques),
            }
        )
    if args.format == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    for rule in payload:
        state = "enabled " if rule["enabled"] else "disabled"
        params = " ".join(f"{key}={value}" for key, value in sorted(rule["params"].items()))
        print(
            f"{rule['rule_id']:<28} {rule['severity']:<9} {state}  "
            f"{rule['description']} ({params}) attack={','.join(rule['techniques'])}"
        )
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    validate_config(config)
    store = EventStore.from_jsonl([args.events])
    actual_list = detect(store, config=config)
    actual = {(finding.rule_id, finding.actor, finding.source_ip) for finding in actual_list}
    try:
        expected_payload = json.loads(Path(args.expected).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"error: invalid JSON in expected file: {exc}", file=sys.stderr)
        return 2
    if not isinstance(expected_payload, list):
        print("error: expected file must contain a JSON list", file=sys.stderr)
        return 2
    expected: set[tuple[str, str, str]] = set()
    for index, item in enumerate(expected_payload, start=1):
        if not isinstance(item, dict):
            print(f"error: expected[{index}] must be a JSON object", file=sys.stderr)
            return 2
        missing = [key for key in ("rule_id", "actor", "source_ip") if key not in item]
        if missing:
            print(
                f"error: expected[{index}] is missing field(s): {', '.join(missing)}",
                file=sys.stderr,
            )
            return 2
        expected.add((str(item["rule_id"]), str(item["actor"]), str(item["source_ip"])))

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

    rule_ids = sorted({item[0] for item in actual} | {item[0] for item in expected})
    print("per-rule:")
    print(f"  {'rule':<28} {'detected':>8} {'expected':>8} {'tp':>3} {'fp':>3} {'fn':>3}")
    for rule_id in rule_ids:
        rule_actual = {item for item in actual if item[0] == rule_id}
        rule_expected = {item for item in expected if item[0] == rule_id}
        rule_tp = rule_actual & rule_expected
        rule_fp = rule_actual - rule_expected
        rule_fn = rule_expected - rule_actual
        print(
            f"  {rule_id:<28} {len(rule_actual):>8} {len(rule_expected):>8} "
            f"{len(rule_tp):>3} {len(rule_fp):>3} {len(rule_fn):>3}"
        )

    for item in sorted(false_positive):
        print(f"  false positive: {item}")
    for item in sorted(false_negative):
        print(f"  false negative: {item}")
    return 0 if not false_positive and not false_negative else 1


def _cmd_investigate(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    validate_config(config)
    store = EventStore.from_jsonl(args.events)
    investigation = investigate(
        store,
        actor=args.actor,
        source_ip=args.source_ip,
        rule=args.rule,
        event=args.event,
        config=config,
    )
    if args.format == "json":
        text = render_investigation_json(investigation)
    else:
        text = render_investigation_text(investigation)
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text + "\n", encoding="utf-8")
        print(f"investigation: {output_path}", file=sys.stderr)
    else:
        print(text)
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    if args.audit_command != "verify":
        return 2
    expected_head = args.expect_head
    if args.head_file:
        try:
            expected_head = Path(args.head_file).read_text(encoding="utf-8-sig").strip()
        except FileNotFoundError:
            print(f"error: head file not found: {args.head_file}", file=sys.stderr)
            return 2
    try:
        verification = verify_audit(args.path, expected_head=expected_head)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if verification.ok:
        print(f"audit ok: {verification.entries} entries")
        print(f"head: {verification.head}")
        return 0
    print(f"audit invalid: {verification.error}", file=sys.stderr)
    return 1
