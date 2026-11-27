"""Earliest-arrival propagation in one time-ordered sweep, O(E log E).

The sweep sorts events by ``(time, event_id)`` and keeps the compromised hosts, the captured
accounts and the open interactive sessions. A hop propagates only if its source was
compromised and its account captured strictly before the hop. Remediation actions are
merged into the same timeline (they sort before log events at the same second).

Two passes give the three-valued scope. The *definite* pass trusts only resolved sources.
The *relaxed* pass lets a logon whose source IP had no lease act as if it came from a
compromised host (the account must still be captured strictly before). Anything the relaxed
pass reaches and the definite pass does not is ``possible``, and it never feeds the
definite pass, so ``possible`` propagates only as ``possible``.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from causalhops.model import (
    COMPROMISED,
    EXPLICIT,
    INTERACTIVE_TYPES,
    LOGOFF,
    LOGON,
    POSSIBLE,
    SEED_ID,
    Config,
    Event,
    Finding,
    Key,
    Scope,
    Step,
    exposes_credentials,
)
from causalhops.remediation import REIMAGE, RESET, Action, Remediation

_SEED, _REMEDIATION, _EVENT = 0, 1, 2


@dataclass(slots=True)
class _Episode:
    key: Key
    steps: tuple[Step, ...]


@dataclass(slots=True)
class _Session:
    account: str
    event_id: int
    logon_type: int


def _merge(*groups: Iterable[Step]) -> tuple[Step, ...]:
    unique = {step for group in groups for step in group}
    return tuple(sorted(unique, key=Step.order))


class _Sweep:
    def __init__(
        self,
        seed_host: str,
        seed_account: str,
        since: int,
        config: Config,
        wildcard: bool,
    ) -> None:
        self.seed_host = seed_host
        self.seed_account = seed_account
        self.since = since
        self.config = config
        self.wildcard = wildcard
        self.hosts: dict[str, _Episode] = {}
        self.accounts: dict[str, _Episode] = {}
        self.first_hosts: dict[str, _Episode] = {}
        self.first_accounts: dict[str, _Episode] = {}
        self.sessions: dict[str, dict[str, _Session]] = {}

    def run(self, events: Iterable[Event], remediation: Remediation) -> None:
        timeline: list[tuple[int, int, int, object]] = [(self.since, _SEED, SEED_ID, None)]
        for index, action in enumerate(remediation.actions):
            timeline.append((action.time, _REMEDIATION, index, action))
        for event in events:
            timeline.append((event.time, _EVENT, event.event_id, event))
        timeline.sort(key=lambda item: item[:3])
        for _, phase, _, payload in timeline:
            if phase == _SEED:
                self._seed()
            elif phase == _REMEDIATION:
                assert isinstance(payload, Action)
                self._remediate(payload)
            else:
                assert isinstance(payload, Event)
                self._event(payload)

    # -- state changes -------------------------------------------------------------

    def _seed(self) -> None:
        key = (self.since, SEED_ID)
        host_step = Step(
            "seed-host", SEED_ID, self.since, SEED_ID, self.seed_host, self.seed_account
        )
        account_step = Step(
            "seed-account", SEED_ID, self.since, SEED_ID, self.seed_host, self.seed_account
        )
        self._capture(self.seed_account, key, (account_step,))
        self._compromise(self.seed_host, key, (host_step,))

    def _compromise(self, host: str, key: Key, steps: tuple[Step, ...]) -> None:
        episode = _Episode(key, steps)
        self.hosts[host] = episode
        self.first_hosts.setdefault(host, episode)
        for session in list(self.sessions.get(host, {}).values()):
            step = Step(
                "capture",
                session.event_id,
                key[0],
                key[1],
                host,
                session.account,
                logon_type=session.logon_type,
                code=4624,
            )
            self._capture(session.account, key, _merge(steps, (step,)))

    def _capture(self, account: str, key: Key, steps: tuple[Step, ...]) -> None:
        if account in self.accounts:
            return
        episode = _Episode(key, steps)
        self.accounts[account] = episode
        self.first_accounts.setdefault(account, episode)

    def _remediate(self, action: Action) -> None:
        if action.action == REIMAGE:
            self.hosts.pop(action.name, None)
            self.sessions.pop(action.name, None)
        elif action.action == RESET:
            self.accounts.pop(action.name, None)
            for table in self.sessions.values():
                for sid in [s for s, v in table.items() if v.account == action.name]:
                    del table[sid]

    # -- events --------------------------------------------------------------------

    def _event(self, event: Event) -> None:
        if event.kind == LOGON:
            self._logon(event)
        elif event.kind == EXPLICIT:
            self._explicit(event)
        elif event.kind == LOGOFF and event.logon_id is not None:
            self.sessions.get(event.host, {}).pop(event.logon_id, None)

    def _logon(self, event: Event) -> None:
        if event.source != event.host:
            self._hop(event)
        if event.logon_type in INTERACTIVE_TYPES:
            session_id = event.logon_id or f"#{event.event_id}"
            self.sessions.setdefault(event.host, {})[session_id] = _Session(
                event.account, event.event_id, event.logon_type or 0
            )
        host = self.hosts.get(event.host)
        if host and host.key <= event.key and exposes_credentials(event.logon_type, self.config):
            step = Step(
                "capture",
                event.event_id,
                event.time,
                event.event_id,
                event.host,
                event.account,
                logon_type=event.logon_type,
                code=event.code,
            )
            self._capture(event.account, event.key, _merge(host.steps, (step,)))

    def _explicit(self, event: Event) -> None:
        host = self.hosts.get(event.host)
        if host and host.key <= event.key:
            step = Step(
                "capture",
                event.event_id,
                event.time,
                event.event_id,
                event.host,
                event.account,
                code=event.code,
            )
            self._capture(event.account, event.key, _merge(host.steps, (step,)))

    def _hop(self, event: Event) -> None:
        if event.host in self.hosts:
            return
        account = self.accounts.get(event.account)
        if account is None or account.key[0] >= event.time:
            return
        if event.source is None:
            if not self.wildcard:
                return
            source_steps: tuple[Step, ...] = ()
        else:
            source = self.hosts.get(event.source)
            if source is None or source.key[0] >= event.time:
                return
            source_steps = source.steps
        step = Step(
            "hop",
            event.event_id,
            event.time,
            event.event_id,
            event.host,
            event.account,
            source=event.source,
            source_ip=event.source_ip,
            logon_type=event.logon_type,
            code=event.code,
        )
        self._compromise(event.host, event.key, _merge(source_steps, account.steps, (step,)))


def run_pass(
    events: Iterable[Event],
    seed_host: str,
    seed_account: str,
    since: int,
    config: Config | None = None,
    remediation: Remediation | None = None,
    *,
    wildcard: bool = False,
) -> tuple[dict[str, Finding], dict[str, Finding]]:
    """One sweep. Returns earliest findings per host and per account.

    With ``wildcard`` the pass is the relaxed one and every finding has status ``possible``.
    """
    sweep = _Sweep(seed_host, seed_account, since, config or Config(), wildcard)
    sweep.run(events, remediation or Remediation())
    status = POSSIBLE if wildcard else COMPROMISED

    def findings(kind: str, firsts: dict[str, _Episode]) -> dict[str, Finding]:
        return {
            name: Finding(name, kind, status, ep.key[0], ep.key[1], ep.steps)
            for name, ep in firsts.items()
        }

    return findings("host", sweep.first_hosts), findings("account", sweep.first_accounts)


def scope(
    events: Iterable[Event],
    seed_host: str,
    seed_account: str,
    since: int,
    config: Config | None = None,
    remediation: Remediation | None = None,
) -> Scope:
    """Three-valued scope: ``compromised``, ``possible`` or (absent) ``not reached``."""
    config = config or Config()
    ordered = list(events)
    hosts, accounts = run_pass(ordered, seed_host, seed_account, since, config, remediation)
    if any(e.kind == LOGON and e.source is None for e in ordered):
        relaxed_hosts, relaxed_accounts = run_pass(
            ordered, seed_host, seed_account, since, config, remediation, wildcard=True
        )
        hosts.update({n: f for n, f in relaxed_hosts.items() if n not in hosts})
        accounts.update({n: f for n, f in relaxed_accounts.items() if n not in accounts})
    return Scope(seed_host, seed_account, since, config, hosts, accounts)
