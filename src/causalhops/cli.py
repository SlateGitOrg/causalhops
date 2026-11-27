"""Command line interface: scope, why, compare, demo and synth."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections.abc import Sequence

from causalhops import synth
from causalhops.ingest import IngestError, iter_names, load_events, load_leases
from causalhops.model import (
    Config,
    Event,
    Finding,
    Scope,
    format_time,
    normalize_account,
    normalize_host,
    parse_time,
)
from causalhops.remediation import Remediation, load_remediation
from causalhops.report import (
    finding_to_dict,
    render_compare,
    render_scope,
    render_why,
    scope_to_dict,
)
from causalhops.static import StaticScope, static_scope
from causalhops.sweep import scope as run_scope


def _add_data_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--events", required=True, help="Windows Security events (JSONL)")
    parser.add_argument(
        "--dhcp", required=True, help="DHCP leases (CSV: ip,host,lease_start,lease_end)"
    )
    parser.add_argument("--remediation", help="optional CSV: action,name,time (reimage|reset)")
    parser.add_argument("--seed-host", required=True, help="host the intrusion started on")
    parser.add_argument("--seed-account", required=True, help="account captured at the start")
    parser.add_argument("--since", required=True, help="ISO 8601 time the seed was compromised")
    parser.add_argument(
        "--type3-exposes-credentials",
        action="store_true",
        help="assume network logons leave credentials on the target host",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="causalhops",
        description="Scope lateral movement with time-respecting, credential-aware hops.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    scope_cmd = commands.add_parser(
        "scope", help="list compromised and possible hosts and accounts"
    )
    _add_data_args(scope_cmd)
    why_cmd = commands.add_parser("why", help="print the witness chain for a host or account")
    _add_data_args(why_cmd)
    why_cmd.add_argument("name", help="host or account to explain")
    compare_cmd = commands.add_parser("compare", help="static graph scope versus temporal scope")
    _add_data_args(compare_cmd)
    demo_cmd = commands.add_parser("demo", help="generate the seeded scenario and scope it")
    demo_cmd.add_argument("--seed", type=int, default=synth.DEFAULT_SEED)
    demo_cmd.add_argument("--json", action="store_true", help="machine-readable output")
    synth_cmd = commands.add_parser("synth", help="write the seeded scenario files")
    synth_cmd.add_argument("--out", required=True, help="output directory")
    synth_cmd.add_argument("--seed", type=int, default=synth.DEFAULT_SEED)
    return parser


def _analyse(
    events: Sequence[Event],
    remediation: Remediation,
    seed_host: str,
    seed_account: str,
    since: int,
    config: Config,
) -> tuple[Scope, StaticScope]:
    scope = run_scope(events, seed_host, seed_account, since, config, remediation)
    return scope, static_scope(events, seed_host)


def _load(args: argparse.Namespace) -> tuple[list[Event], Remediation, str, str, int, Config]:
    leases = load_leases(args.dhcp)
    events = load_events(args.events, leases).events
    remediation = load_remediation(args.remediation) if args.remediation else Remediation()
    config = Config(type3_exposes_credentials=args.type3_exposes_credentials)
    return (
        events,
        remediation,
        normalize_host(args.seed_host),
        normalize_account(args.seed_account),
        parse_time(args.since),
        config,
    )


def _check_seed_host(events: Sequence[Event], host: str) -> None:
    if host not in set(iter_names(events)):
        raise ValueError(f"seed host {host!r} appears in no event")


def _emit(payload: object, as_json: bool, text: str) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True) if as_json else text)


def _cmd_scope(args: argparse.Namespace) -> int:
    events, remediation, host, account, since, config = _load(args)
    _check_seed_host(events, host)
    scope, static = _analyse(events, remediation, host, account, since, config)
    _emit(scope_to_dict(scope, static), args.json, render_scope(scope))
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    events, remediation, host, account, since, config = _load(args)
    _check_seed_host(events, host)
    scope, static = _analyse(events, remediation, host, account, since, config)
    _emit(scope_to_dict(scope, static), args.json, render_compare(scope, static))
    return 0


def _cmd_why(args: argparse.Namespace) -> int:
    events, remediation, host, account, since, config = _load(args)
    scope = run_scope(events, host, account, since, config, remediation)
    name = normalize_host(args.name)
    finding: Finding | None = scope.hosts.get(name) or scope.accounts.get(
        normalize_account(args.name)
    )
    if finding is None and name not in set(iter_names(events)):
        print(f"error: {args.name!r} appears in no event", file=sys.stderr)
        return 2
    _emit(finding_to_dict(finding, name), args.json, render_why(name, finding))
    return 0


def _demo_report(seed: int) -> tuple[dict, str]:
    bundle = synth.generate(seed)
    with tempfile.TemporaryDirectory() as tmp:
        paths = synth.write_bundle(bundle, tmp)
        leases = load_leases(paths["dhcp"])
        parsed = load_events(paths["events"], leases)
        remediation = load_remediation(paths["remediation"])
    truth = bundle.truth
    scope, static = _analyse(
        parsed.events, remediation, truth.seed_host, truth.seed_account, truth.since, Config()
    )
    matches = (
        set(scope.compromised_hosts()) == set(truth.hosts)
        and set(scope.captured_accounts()) == set(truth.accounts)
        and set(scope.possible_hosts()) == set(truth.possible_hosts)
    )
    payload = scope_to_dict(scope, static)
    payload["matches_ground_truth"] = matches
    payload["why_dc01"] = finding_to_dict(scope.hosts.get("dc01"), "dc01")
    days = (max(e.time for e in parsed.events) - min(e.time for e in parsed.events)) // 86400 + 1
    header = (
        f"causalhops demo (seed {seed})\n"
        f"data: {days} days, {len(bundle.hosts)} hosts, {parsed.stats.logons:,} logon events, "
        f"{len(leases)} DHCP leases, {bundle.reassignments} IP reassignments\n"
        f"remediation: {sum(1 for r in bundle.remediation if r[0] == 'reimage')} reimages, "
        f"{sum(1 for r in bundle.remediation if r[0] == 'reset')} account resets\n"
        f"seed: host {truth.seed_host}, account {truth.seed_account}, "
        f"since {format_time(truth.since)}"
    )
    verdict = (
        f"temporal scope matches the planted intrusion: {len(truth.hosts)} hosts, "
        f"{len(truth.accounts)} accounts"
        if matches
        else "temporal scope does NOT match the planted intrusion"
    )
    text = "\n\n".join(
        [
            header,
            render_compare(scope, static),
            verdict,
            render_why("dc01", scope.hosts.get("dc01")),
        ]
    )
    return payload, text


def _cmd_demo(args: argparse.Namespace) -> int:
    payload, text = _demo_report(args.seed)
    _emit(payload, args.json, text)
    return 0 if payload["matches_ground_truth"] else 1


def _cmd_synth(args: argparse.Namespace) -> int:
    bundle = synth.generate(args.seed)
    paths = synth.write_bundle(bundle, args.out)
    for label in ("events", "dhcp", "remediation", "truth"):
        print(f"wrote {paths[label]}")
    print(f"{len(bundle.events):,} events; seed host {synth.SEED_HOST}, "
          f"seed account {synth.SEED_ACCOUNT}, since {format_time(synth.SINCE)}")  # fmt: skip
    return 0


_HANDLERS = {
    "scope": _cmd_scope,
    "why": _cmd_why,
    "compare": _cmd_compare,
    "demo": _cmd_demo,
    "synth": _cmd_synth,
}


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _HANDLERS[args.command](args)
    except (IngestError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
