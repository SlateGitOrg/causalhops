"""A deliberately naive reference: re-apply the hop rule over shuffled events to a fixpoint.

It shares no code with the sweep except the model's rule helpers. Every pass visits the
events in a fresh random order and relaxes the earliest known key of each host and account;
it stops when a full pass changes nothing. Used by the tests to check the sweep.
Remediation is out of scope for the oracle.
"""

from __future__ import annotations

import random
from collections.abc import Sequence

from causalhops.model import (
    EXPLICIT,
    INTERACTIVE_TYPES,
    LOGOFF,
    LOGON,
    SEED_ID,
    Config,
    Event,
    Key,
    exposes_credentials,
)


def _relax(table: dict[str, Key], name: str, key: Key) -> bool:
    if name in table and table[name] <= key:
        return False
    table[name] = key
    return True


def _sessions(events: Sequence[Event]) -> list[tuple[Event, Key | None]]:
    """Pair each interactive logon with the first later logoff of the same session."""
    logoffs: dict[tuple[str, str], list[Key]] = {}
    for event in events:
        if event.kind == LOGOFF and event.logon_id is not None:
            logoffs.setdefault((event.host, event.logon_id), []).append(event.key)
    paired = []
    for event in events:
        if event.kind != LOGON or event.logon_type not in INTERACTIVE_TYPES:
            continue
        later = [k for k in logoffs.get((event.host, event.logon_id or ""), []) if k > event.key]
        paired.append((event, min(later) if later else None))
    return paired


def naive_scope(
    events: Sequence[Event],
    seed_host: str,
    seed_account: str,
    since: int,
    config: Config | None = None,
    *,
    wildcard: bool = False,
    seed: int = 0,
) -> tuple[dict[str, Key], dict[str, Key]]:
    """Earliest ``(time, event_id)`` per compromised host and captured account."""
    config = config or Config()
    rng = random.Random(seed)
    hosts: dict[str, Key] = {seed_host: (since, SEED_ID)}
    accounts: dict[str, Key] = {seed_account: (since, SEED_ID)}
    sessions = _sessions(events)
    order = list(events)
    changed = True
    while changed:
        changed = False
        rng.shuffle(order)
        for event in order:
            if event.kind == LOGON:
                if event.source != event.host:
                    holder = hosts.get(event.source) if event.source else None
                    source_ok = (holder is not None and holder[0] < event.time) or (
                        event.source is None and wildcard
                    )
                    captured = accounts.get(event.account)
                    if source_ok and captured is not None and captured[0] < event.time:
                        changed |= _relax(hosts, event.host, event.key)
                holder = hosts.get(event.host)
                if (
                    holder is not None
                    and holder <= event.key
                    and event.logon_type not in INTERACTIVE_TYPES
                    and exposes_credentials(event.logon_type, config)
                ):
                    changed |= _relax(accounts, event.account, event.key)
            elif event.kind == EXPLICIT:
                holder = hosts.get(event.host)
                if holder is not None and holder <= event.key:
                    changed |= _relax(accounts, event.account, event.key)
        for logon, logoff in sessions:
            holder = hosts.get(logon.host)
            if holder is not None:
                capture = max(logon.key, holder)
                if logoff is None or capture < logoff:
                    changed |= _relax(accounts, logon.account, capture)
    return hosts, accounts
