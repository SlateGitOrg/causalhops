"""Remediation timeline: host reimages and account resets.

CSV header ``action,name,time`` where action is ``reimage`` (a host) or ``reset`` (an
account). After a reimage the host is clean and its sessions are gone; after a reset the
account's captured credentials are void and its open sessions no longer hold usable ones.
"""

from __future__ import annotations

import csv
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from causalhops.ingest import IngestError
from causalhops.model import normalize_account, normalize_host, parse_time

REIMAGE = "reimage"
RESET = "reset"


@dataclass(frozen=True, slots=True)
class Action:
    time: int
    action: str
    name: str


@dataclass(frozen=True)
class Remediation:
    actions: tuple[Action, ...] = ()

    def cleared_between(self, action: str, name: str, after: int, upto: int) -> bool:
        """True if ``name`` was reimaged/reset at a time ``r`` with ``after < r <= upto``."""
        return any(
            a.action == action and a.name == name and after < a.time <= upto for a in self.actions
        )


def parse_remediation(lines: Iterable[str]) -> Remediation:
    reader = csv.DictReader(line for line in lines if line.strip())
    needed = {"action", "name", "time"}
    if reader.fieldnames is None or not needed <= set(reader.fieldnames):
        raise IngestError(f"remediation CSV needs the columns {sorted(needed)}")
    actions = []
    for number, row in enumerate(reader, start=2):
        action = (row["action"] or "").strip().lower()
        if action not in (REIMAGE, RESET):
            raise IngestError(f"remediation CSV row {number}: unknown action {action!r}")
        try:
            when = parse_time(row["time"])
        except (ValueError, AttributeError) as exc:
            raise IngestError(f"remediation CSV row {number}: {exc}") from exc
        name = normalize_host(row["name"]) if action == REIMAGE else normalize_account(row["name"])
        actions.append(Action(when, action, name))
    return Remediation(tuple(sorted(actions, key=lambda a: (a.time, a.action, a.name))))


def load_remediation(path: str | Path) -> Remediation:
    with open(path, encoding="utf-8", newline="") as handle:
        return parse_remediation(handle)
