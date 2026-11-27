"""Parse Windows Security events (JSONL) and a DHCP lease CSV into resolved events.

Event fields read (names follow the Windows event schema):

* 4624 logon: ``EventRecordID``, ``TimeCreated``, ``Computer``, ``TargetUserName``,
  ``LogonType`` (2, 3 or 10 are kept), ``TargetLogonId``, ``IpAddress``, ``WorkstationName``.
* 4648 explicit credentials: ``Computer`` (where they were used), ``TargetUserName`` (the
  account whose credentials were used), optional ``TargetServerName``.
* 4634 / 4647 logoff: ``Computer``, ``TargetUserName``, ``TargetLogonId``.

``EventRecordID`` must be unique across the export; it is the tie-breaker for events with
the same timestamp. Machine accounts (``name$``) and anonymous logons are dropped.
"""

from __future__ import annotations

import csv
import json
from bisect import bisect_right
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from causalhops.model import (
    CODE_KINDS,
    EXPLICIT,
    LOGOFF,
    LOGON,
    LOGON_TYPES,
    Event,
    normalize_account,
    normalize_host,
    parse_time,
)

NO_ADDRESS = frozenset({"", "-", "::1", "127.0.0.1", "0.0.0.0"})
IGNORED_ACCOUNTS = frozenset({"", "-", "anonymous logon"})


class IngestError(ValueError):
    """Raised for malformed input, with the line or row that caused it."""


@dataclass(frozen=True, slots=True)
class Lease:
    ip: str
    host: str
    start: int
    end: int | None  # exclusive; None means the lease is still open


class LeaseTable:
    """Resolve an IP address to the host that held it at a given time."""

    def __init__(self, leases: Iterable[Lease]) -> None:
        grouped: dict[str, list[Lease]] = {}
        for lease in leases:
            grouped.setdefault(lease.ip, []).append(lease)
        self._leases = {
            ip: sorted(ls, key=lambda x: (x.start, x.host)) for ip, ls in grouped.items()
        }
        self._starts = {ip: [x.start for x in ls] for ip, ls in self._leases.items()}

    def __len__(self) -> int:
        return sum(len(ls) for ls in self._leases.values())

    def resolve(self, ip: str, time: int) -> str | None:
        """Host holding ``ip`` at ``time`` (start inclusive, end exclusive), or ``None``.

        If leases overlap, the one that started last wins.
        """
        leases = self._leases.get(ip)
        if not leases:
            return None
        for index in range(bisect_right(self._starts[ip], time) - 1, -1, -1):
            lease = leases[index]
            if lease.end is None or time < lease.end:
                return lease.host
        return None


def parse_leases(lines: Iterable[str]) -> LeaseTable:
    """Parse CSV text with header ``ip,host,lease_start,lease_end`` (empty end = open)."""
    reader = csv.DictReader(line for line in lines if line.strip())
    needed = {"ip", "host", "lease_start", "lease_end"}
    if reader.fieldnames is None or not needed <= set(reader.fieldnames):
        raise IngestError(f"lease CSV needs the columns {sorted(needed)}")
    leases = []
    for number, row in enumerate(reader, start=2):
        try:
            end_text = (row["lease_end"] or "").strip()
            leases.append(
                Lease(
                    ip=row["ip"].strip(),
                    host=normalize_host(row["host"]),
                    start=parse_time(row["lease_start"]),
                    end=parse_time(end_text) if end_text else None,
                )
            )
        except (ValueError, AttributeError, TypeError) as exc:
            raise IngestError(f"lease CSV row {number}: {exc}") from exc
    return LeaseTable(leases)


def load_leases(path: str | Path) -> LeaseTable:
    with open(path, encoding="utf-8", newline="") as handle:
        return parse_leases(handle)


@dataclass
class IngestStats:
    lines: int = 0
    events: int = 0
    logons: int = 0
    ignored_code: int = 0
    ignored_logon_type: int = 0
    ignored_account: int = 0
    unresolved_sources: int = 0


@dataclass(frozen=True)
class Parsed:
    events: list[Event]
    stats: IngestStats


def _field(obj: dict, name: str, line_no: int) -> object:
    value = obj.get(name)
    if value is None or value == "":
        raise IngestError(f"line {line_no}: missing field {name}")
    return value


def _resolve_source(
    obj: dict, host: str, time: int, leases: LeaseTable
) -> tuple[str | None, str | None]:
    """Return (source host, source ip). The IP wins; WorkstationName is the fallback."""
    ip = str(obj.get("IpAddress") or "").strip()
    if ip not in NO_ADDRESS:
        return leases.resolve(ip, time), ip
    name = str(obj.get("WorkstationName") or "").strip()
    if name in NO_ADDRESS:
        return None, None
    return normalize_host(name), None


def parse_events(lines: Iterable[str], leases: LeaseTable) -> Parsed:
    """Parse JSONL text into events sorted by ``(time, event_id)``."""
    stats = IngestStats()
    events: list[Event] = []
    seen: set[int] = set()
    for line_no, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        stats.lines += 1
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise IngestError(f"line {line_no}: invalid JSON ({exc.msg})") from exc
        if not isinstance(obj, dict):
            raise IngestError(f"line {line_no}: expected a JSON object")
        try:
            code = int(_field(obj, "EventID", line_no))
            if code not in CODE_KINDS:
                stats.ignored_code += 1
                continue
            event_id = int(_field(obj, "EventRecordID", line_no))
            time = parse_time(str(_field(obj, "TimeCreated", line_no)))
        except (TypeError, ValueError) as exc:
            raise IngestError(f"line {line_no}: {exc}") from exc
        if event_id < 0:
            raise IngestError(f"line {line_no}: EventRecordID must not be negative")
        if event_id in seen:
            raise IngestError(f"line {line_no}: duplicate EventRecordID {event_id}")
        host = normalize_host(str(_field(obj, "Computer", line_no)))
        account = normalize_account(str(_field(obj, "TargetUserName", line_no)))
        if account.endswith("$") or account in IGNORED_ACCOUNTS:
            stats.ignored_account += 1
            continue
        kind = CODE_KINDS[code]
        if kind == LOGON:
            try:
                logon_type = int(_field(obj, "LogonType", line_no))
            except (TypeError, ValueError) as exc:
                raise IngestError(f"line {line_no}: bad LogonType") from exc
            if logon_type not in LOGON_TYPES:
                stats.ignored_logon_type += 1
                continue
            if logon_type == 2:
                source, source_ip = host, None
            else:
                source, source_ip = _resolve_source(obj, host, time, leases)
            if source is None:
                stats.unresolved_sources += 1
            event = Event(
                event_id=event_id,
                code=code,
                time=time,
                host=host,
                account=account,
                logon_type=logon_type,
                logon_id=str(obj["TargetLogonId"]).lower() if obj.get("TargetLogonId") else None,
                source=source,
                source_ip=source_ip,
            )
            stats.logons += 1
        elif kind == EXPLICIT:
            peer = obj.get("TargetServerName")
            event = Event(
                event_id=event_id,
                code=code,
                time=time,
                host=host,
                account=account,
                peer=normalize_host(str(peer)) if peer else None,
            )
        else:
            assert kind == LOGOFF
            event = Event(
                event_id=event_id,
                code=code,
                time=time,
                host=host,
                account=account,
                logon_id=str(_field(obj, "TargetLogonId", line_no)).lower(),
            )
        seen.add(event_id)
        events.append(event)
    events.sort(key=lambda e: e.key)
    stats.events = len(events)
    return Parsed(events=events, stats=stats)


def load_events(path: str | Path, leases: LeaseTable) -> Parsed:
    with open(path, encoding="utf-8") as handle:
        return parse_events(handle, leases)


def iter_names(events: Iterable[Event]) -> Iterator[str]:
    """Every host and account name an event mentions (used to validate CLI lookups)."""
    for event in events:
        yield event.host
        yield event.account
        if event.source:
            yield event.source
        if event.peer:
            yield event.peer
