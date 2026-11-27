"""Text and JSON rendering of scopes, comparisons and witness chains."""

from __future__ import annotations

from causalhops.model import (
    COMPROMISED,
    INTERACTIVE_TYPES,
    LOGON_TYPE_NAMES,
    NOT_REACHED,
    POSSIBLE,
    Finding,
    Scope,
    Step,
    format_time,
)
from causalhops.static import StaticScope


def _logon_label(logon_type: int | None) -> str:
    return f"type {logon_type} {LOGON_TYPE_NAMES.get(logon_type or 0, 'unknown')}"


def describe_step(step: Step) -> str:
    if step.kind == "seed-host":
        return f"seed: host {step.host} is compromised"
    if step.kind == "seed-account":
        return f"seed: account {step.account} is captured"
    if step.kind == "hop":
        if step.source is None:
            origin = f"unresolved source IP {step.source_ip or 'unknown'} (no DHCP lease then)"
        else:
            origin = step.source
        return (
            f"hop {origin} -> {step.host} as {step.account}, "
            f"{_logon_label(step.logon_type)} (4624 event {step.event_id})"
        )
    if step.code == 4648:
        return (
            f"capture {step.account}: explicit credentials used on {step.host} "
            f"(4648 event {step.event_id})"
        )
    if step.logon_type in INTERACTIVE_TYPES:
        return (
            f"capture {step.account}: {_logon_label(step.logon_type)} session on compromised "
            f"{step.host} (4624 event {step.event_id})"
        )
    return (
        f"capture {step.account}: {_logon_label(step.logon_type)} logon on compromised "
        f"{step.host} exposes credentials (4624 event {step.event_id})"
    )


def render_why(name: str, finding: Finding | None) -> str:
    if finding is None:
        return f"{name}: not reached (no time-respecting path from the seed)"
    lines = [f"{name} ({finding.kind}): {finding.status} at {format_time(finding.time)}"]
    if finding.status == POSSIBLE:
        lines.append("  possible: the chain passes through a logon whose source IP had no lease")
    for number, step in enumerate(finding.witness, start=1):
        lines.append(f"  {number:>2}. {format_time(step.time)}  {describe_step(step)}")
    return "\n".join(lines)


def _finding_line(finding: Finding) -> str:
    last = finding.witness[-1]
    if last.kind in ("seed-host", "seed-account"):
        how = "seed"
    elif last.kind == "hop":
        origin = last.source or f"unresolved {last.source_ip}"
        how = f"via {last.account}, {origin} -> {last.host}"
    elif last.code == 4648:
        how = "explicit credentials"
    else:
        how = _logon_label(last.logon_type)
    return f"  {finding.name:<12} {format_time(finding.time)}  {how}"


def render_scope(scope: Scope) -> str:
    type3 = "yes" if scope.config.type3_exposes_credentials else "no"
    lines = [
        f"seed: host {scope.seed_host}, account {scope.seed_account}, "
        f"since {format_time(scope.since)}",
        f"type 3 logons expose credentials: {type3}",
    ]
    sections = (
        ("compromised hosts", scope.hosts, scope.compromised_hosts()),
        ("possible hosts", scope.hosts, scope.possible_hosts()),
        ("captured accounts", scope.accounts, scope.captured_accounts()),
        ("possible accounts", scope.accounts, scope.possible_accounts()),
    )
    for title, table, names in sections:
        lines.append("")
        lines.append(f"{title} ({len(names)}):")
        lines.extend(_finding_line(table[name]) for name in names)
    return "\n".join(lines)


def comparison_rows(scope: Scope, static: StaticScope) -> list[tuple[str, int, int]]:
    temporal_hosts = len(scope.compromised_hosts()) + len(scope.possible_hosts())
    temporal_accounts = len(scope.captured_accounts()) + len(scope.possible_accounts())
    return [
        ("static graph (undirected BFS)", len(static.hosts), len(static.accounts)),
        ("temporal: compromised", len(scope.compromised_hosts()), len(scope.captured_accounts())),
        ("temporal: possible", len(scope.possible_hosts()), len(scope.possible_accounts())),
        (
            "static minus temporal",
            len(static.hosts) - temporal_hosts,
            len(static.accounts) - temporal_accounts,
        ),
    ]


def render_compare(scope: Scope, static: StaticScope) -> str:
    rows = comparison_rows(scope, static)
    width = max(len(label) for label, _, _ in rows)
    lines = [
        f"static vs temporal scope (seed {scope.seed_host} / {scope.seed_account}, "
        f"since {format_time(scope.since)})",
        "",
        f"{'scope':<{width}}  {'hosts':>5}  {'accounts':>8}",
    ]
    lines.extend(f"{label:<{width}}  {hosts:>5}  {accounts:>8}" for label, hosts, accounts in rows)
    return "\n".join(lines)


def step_to_dict(step: Step) -> dict:
    return {
        "kind": step.kind,
        "event_id": step.event_id,
        "time": format_time(step.time),
        "host": step.host,
        "account": step.account,
        "source": step.source,
        "source_ip": step.source_ip,
        "logon_type": step.logon_type,
        "description": describe_step(step),
    }


def finding_to_dict(finding: Finding | None, name: str) -> dict:
    if finding is None:
        return {"name": name, "status": NOT_REACHED, "witness": []}
    return {
        "name": finding.name,
        "kind": finding.kind,
        "status": finding.status,
        "time": format_time(finding.time),
        "witness": [step_to_dict(step) for step in finding.witness],
    }


def scope_to_dict(scope: Scope, static: StaticScope | None = None) -> dict:
    def listing(table: dict[str, Finding], names: tuple[str, ...]) -> list[dict]:
        return [
            {
                "name": n,
                "status": table[n].status,
                "time": format_time(table[n].time),
                "witness_events": [s.event_id for s in table[n].witness if s.event_id >= 0],
            }
            for n in names
        ]

    result = {
        "seed_host": scope.seed_host,
        "seed_account": scope.seed_account,
        "since": format_time(scope.since),
        "type3_exposes_credentials": scope.config.type3_exposes_credentials,
        "compromised_hosts": listing(scope.hosts, scope.compromised_hosts()),
        "possible_hosts": listing(scope.hosts, scope.possible_hosts()),
        "captured_accounts": listing(scope.accounts, scope.captured_accounts()),
        "possible_accounts": listing(scope.accounts, scope.possible_accounts()),
    }
    if static is not None:
        result["static"] = {"hosts": len(static.hosts), "accounts": len(static.accounts)}
    return result


def status_of(scope: Scope, name: str) -> str:
    if name in scope.hosts:
        return scope.hosts[name].status
    if name in scope.accounts:
        return scope.accounts[name].status
    return NOT_REACHED


__all__ = [
    "COMPROMISED",
    "comparison_rows",
    "describe_step",
    "finding_to_dict",
    "render_compare",
    "render_scope",
    "render_why",
    "scope_to_dict",
    "status_of",
]
