"""The naive "who touched what" scope, kept only for comparison.

Breadth-first search from the seed host over every resolved logon edge, treated as
undirected, ignoring time, direction and credentials.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass

from causalhops.model import LOGON, Event


@dataclass(frozen=True)
class StaticScope:
    hosts: frozenset[str]
    accounts: frozenset[str]


def static_scope(events: Iterable[Event], seed_host: str) -> StaticScope:
    logons = [e for e in events if e.kind == LOGON]
    neighbours: dict[str, set[str]] = {}
    for event in logons:
        if event.source is not None and event.source != event.host:
            neighbours.setdefault(event.source, set()).add(event.host)
            neighbours.setdefault(event.host, set()).add(event.source)
    reached = {seed_host}
    queue = deque([seed_host])
    while queue:
        for other in sorted(neighbours.get(queue.popleft(), ())):
            if other not in reached:
                reached.add(other)
                queue.append(other)
    accounts = {e.account for e in logons if e.host in reached or e.source in reached}
    return StaticScope(frozenset(reached), frozenset(accounts))
