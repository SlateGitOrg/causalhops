"""Independent re-check of witness chains.

The validator replays a chain's steps against the raw events and the remediation timeline
without using the sweep. For every step it checks that the cited event exists and says what
the step claims, and for every hop that the source was compromised and the account captured
strictly earlier (and not cleared by a reimage or reset since). For every capture it checks
that the host was compromised at that point and, for a session captured at compromise time,
that the session was still open.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from causalhops.model import (
    INTERACTIVE_TYPES,
    LOGOFF,
    LOGON,
    POSSIBLE,
    SEED_ID,
    Config,
    Event,
    Finding,
    Key,
    Step,
)
from causalhops.remediation import REIMAGE, RESET, Remediation


@dataclass
class _State:
    hosts: dict[str, Key]
    accounts: dict[str, Key]


class WitnessValidator:
    def __init__(
        self,
        events: Iterable[Event],
        seed_host: str,
        seed_account: str,
        since: int,
        config: Config | None = None,
        remediation: Remediation | None = None,
    ) -> None:
        self.by_id = {e.event_id: e for e in events}
        self.logoffs: dict[tuple[str, str], list[Key]] = {}
        for event in self.by_id.values():
            if event.kind == LOGOFF and event.logon_id is not None:
                self.logoffs.setdefault((event.host, event.logon_id), []).append(event.key)
        self.seed_host = seed_host
        self.seed_account = seed_account
        self.since = since
        self.config = config or Config()
        self.remediation = remediation or Remediation()

    def check(self, finding: Finding) -> list[str]:
        """Problems found in the finding's witness chain; empty means the chain is valid."""
        problems: list[str] = []
        state = _State({}, {})
        previous: Key | None = None
        allow_unresolved = finding.status == POSSIBLE
        for number, step in enumerate(finding.witness, start=1):
            if previous is not None and step.key < previous:
                problems.append(f"step {number}: out of time order")
            previous = step.key
            found = self._check_step(step, state, allow_unresolved)
            problems.extend(f"step {number}: {text}" for text in found)
        table = state.hosts if finding.kind == "host" else state.accounts
        if table.get(finding.name) != (finding.time, finding.trigger):
            problems.append(f"chain does not establish {finding.kind} {finding.name} at its time")
        return problems

    # -- step checks ---------------------------------------------------------------

    def _check_step(self, step: Step, state: _State, allow_unresolved: bool) -> list[str]:
        if step.kind == "seed-host":
            ok = step.host == self.seed_host and step.key == (self.since, SEED_ID)
            state.hosts[step.host] = step.key
            return [] if ok else ["seed host does not match the seed"]
        if step.kind == "seed-account":
            ok = step.account == self.seed_account and step.key == (self.since, SEED_ID)
            state.accounts[step.account] = step.key
            return [] if ok else ["seed account does not match the seed"]
        event = self.by_id.get(step.event_id)
        if event is None:
            return [f"event {step.event_id} does not exist"]
        if step.kind == "hop":
            return self._check_hop(step, event, state, allow_unresolved)
        if step.kind == "capture":
            return self._check_capture(step, event, state)
        return [f"unknown step kind {step.kind}"]

    def _check_hop(
        self, step: Step, event: Event, state: _State, allow_unresolved: bool
    ) -> list[str]:
        problems = []
        if event.kind != LOGON:
            return [f"event {event.event_id} is not a logon"]
        if (event.host, event.account, event.logon_type) != (
            step.host,
            step.account,
            step.logon_type,
        ):
            problems.append("hop does not match its logon event")
        if step.key != event.key:
            problems.append("hop time does not match its logon event")
        if event.source is None:
            if not allow_unresolved:
                problems.append("hop from an unresolved source in a definite chain")
        else:
            claimed = state.hosts.get(event.source)
            if claimed is None:
                problems.append(f"source {event.source} not compromised earlier in the chain")
            elif claimed[0] >= event.time:
                problems.append(f"source {event.source} compromised at or after the hop")
            elif self.remediation.cleared_between(REIMAGE, event.source, claimed[0], event.time):
                problems.append(f"source {event.source} was reimaged before the hop")
        held = state.accounts.get(event.account)
        if held is None:
            problems.append(f"account {event.account} not captured earlier in the chain")
        elif held[0] >= event.time:
            problems.append(f"account {event.account} captured at or after the hop")
        elif self.remediation.cleared_between(RESET, event.account, held[0], event.time):
            problems.append(f"account {event.account} was reset before the hop")
        state.hosts[event.host] = step.key
        return problems

    def _check_capture(self, step: Step, event: Event, state: _State) -> list[str]:
        problems = []
        if (event.host, event.account) != (step.host, step.account):
            problems.append("capture does not match its event")
        compromised = state.hosts.get(step.host)
        if compromised is None or compromised > step.key:
            problems.append(f"host {step.host} not compromised at the capture")
        elif self.remediation.cleared_between(REIMAGE, step.host, compromised[0], step.time):
            problems.append(f"host {step.host} was reimaged before the capture")
        if event.kind == LOGON and event.logon_type in INTERACTIVE_TYPES:
            problems.extend(self._check_session(step, event))
        elif event.kind == LOGON and event.logon_type == 3:
            if not self.config.type3_exposes_credentials:
                problems.append("network logon captured without the type-3 assumption")
            if step.key != event.key:
                problems.append("network capture must happen at the logon")
        elif event.code == 4648:
            if step.key != event.key:
                problems.append("explicit-credential capture must happen at the event")
        else:
            problems.append(f"event {event.event_id} cannot expose credentials")
        state.accounts[step.account] = step.key
        return problems

    def _check_session(self, step: Step, event: Event) -> list[str]:
        problems = []
        if event.key > step.key:
            problems.append("session starts after the capture")
        closed = [
            k for k in self.logoffs.get((event.host, event.logon_id or ""), []) if event.key < k
        ]
        if closed and min(closed) <= step.key:
            problems.append("session was already logged off at the capture")
        if self.remediation.cleared_between(REIMAGE, step.host, event.time, step.time):
            problems.append("session was wiped by a reimage")
        if self.remediation.cleared_between(RESET, step.account, event.time, step.time):
            problems.append("session credentials were invalidated by a reset")
        return problems
