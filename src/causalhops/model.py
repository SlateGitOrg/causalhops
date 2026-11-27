"""Data model and propagation rules shared by the sweep, the oracle and the validator.

Ordering. Every event has a total order key ``(time, event_id)``. The seed is a
pseudo-event with key ``(since, -1)`` so it sorts before real events at the same second.

Rules, in one place:

* A host becomes *compromised* through a hop: a 4624 logon whose source host was compromised
  strictly earlier (in time) and whose account was captured strictly earlier.
* An account becomes *captured* when it has an interactive session (logon type 2 or 10, from
  the 4624 to its logoff) on a compromised host at or after the compromise, or when it uses
  explicit credentials (4648) on a compromised host. Network logons (type 3) expose nothing
  unless ``Config.type3_exposes_credentials`` is set.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import UTC, datetime

LOGON = "logon"
EXPLICIT = "explicit"
LOGOFF = "logoff"
CODE_KINDS = {4624: LOGON, 4648: EXPLICIT, 4634: LOGOFF, 4647: LOGOFF}

INTERACTIVE_TYPES = frozenset({2, 10})
LOGON_TYPES = frozenset({2, 3, 10})
LOGON_TYPE_NAMES = {2: "interactive", 3: "network", 10: "remote interactive"}

COMPROMISED = "compromised"
POSSIBLE = "possible"
NOT_REACHED = "not reached"

SEED_ID = -1

Key = tuple[int, int]


def normalize_host(name: str) -> str:
    """Lower-case a computer name and drop any DNS suffix."""
    return name.strip().lower().split(".")[0]


def normalize_account(name: str) -> str:
    """Lower-case an account name and drop a DOMAIN\\ prefix or @realm suffix."""
    cleaned = name.strip().lower()
    cleaned = cleaned.rsplit("\\", 1)[-1]
    return cleaned.split("@")[0]


def parse_time(text: str) -> int:
    """Parse an ISO 8601 timestamp to whole epoch seconds. Naive values are taken as UTC."""
    parsed = datetime.fromisoformat(text.strip())
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return math.floor(parsed.timestamp())


def format_time(ts: int) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Config:
    """Switches for assumptions the data cannot settle."""

    type3_exposes_credentials: bool = False


@dataclass(frozen=True, slots=True)
class Event:
    """One resolved Windows Security event.

    For a logon, ``host`` is the target machine and ``source`` the machine the logon came
    from (``None`` when the source IP had no DHCP lease). For 4648, ``host`` is the machine
    where the explicit credentials were used. For a logoff, ``host`` is the machine logged
    off from.
    """

    event_id: int
    code: int
    time: int
    host: str
    account: str
    logon_type: int | None = None
    logon_id: str | None = None
    source: str | None = None
    source_ip: str | None = None
    peer: str | None = None

    @property
    def kind(self) -> str:
        return CODE_KINDS[self.code]

    @property
    def key(self) -> Key:
        return (self.time, self.event_id)


def exposes_credentials(logon_type: int | None, config: Config) -> bool:
    """Whether a logon of this type leaves the account's credentials on the target host."""
    if logon_type in INTERACTIVE_TYPES:
        return True
    return logon_type == 3 and config.type3_exposes_credentials


KIND_RANK = {"seed-host": 0, "seed-account": 1, "hop": 2, "capture": 3}


@dataclass(frozen=True, slots=True)
class Step:
    """One link of a witness chain.

    ``kind`` is ``seed-host``, ``seed-account``, ``hop`` or ``capture``. ``event_id`` is the
    log event behind the step (``-1`` for seeds). ``trigger`` is the id of the event whose
    processing made the step true: it equals ``event_id`` except for a capture of an
    already-open session, which happens when the host is compromised.
    """

    kind: str
    event_id: int
    time: int
    trigger: int
    host: str
    account: str
    source: str | None = None
    source_ip: str | None = None
    logon_type: int | None = None
    code: int | None = None

    @property
    def key(self) -> Key:
        return (self.time, self.trigger)

    def order(self) -> tuple[int, int, int, int, str, str]:
        return (
            self.time,
            self.trigger,
            KIND_RANK[self.kind],
            self.event_id,
            self.host,
            self.account,
        )


@dataclass(frozen=True, slots=True)
class Finding:
    """A host or account that the scope reaches, with the chain that proves it."""

    name: str
    kind: str  # "host" or "account"
    status: str
    time: int
    trigger: int
    witness: tuple[Step, ...]


@dataclass(frozen=True)
class Scope:
    seed_host: str
    seed_account: str
    since: int
    config: Config
    hosts: dict[str, Finding]
    accounts: dict[str, Finding]

    def host_status(self, name: str) -> str:
        finding = self.hosts.get(name)
        return finding.status if finding else NOT_REACHED

    def account_status(self, name: str) -> str:
        finding = self.accounts.get(name)
        return finding.status if finding else NOT_REACHED

    def _names(self, findings: dict[str, Finding], status: str) -> tuple[str, ...]:
        chosen = [f for f in findings.values() if f.status == status]
        return tuple(f.name for f in sorted(chosen, key=lambda f: (f.time, f.trigger, f.name)))

    def compromised_hosts(self) -> tuple[str, ...]:
        return self._names(self.hosts, COMPROMISED)

    def possible_hosts(self) -> tuple[str, ...]:
        return self._names(self.hosts, POSSIBLE)

    def captured_accounts(self) -> tuple[str, ...]:
        return self._names(self.accounts, COMPROMISED)

    def possible_accounts(self) -> tuple[str, ...]:
        return self._names(self.accounts, POSSIBLE)
