from __future__ import annotations

import pytest

from causalhops import synth
from causalhops.ingest import parse_events, parse_leases
from causalhops.model import Config
from causalhops.remediation import parse_remediation
from causalhops.static import static_scope
from causalhops.sweep import scope


class Scenario:
    def __init__(self) -> None:
        self.bundle = synth.generate(synth.DEFAULT_SEED)
        self.leases = parse_leases(self.bundle.lease_lines())
        self.parsed = parse_events(self.bundle.event_lines(), self.leases)
        self.events = self.parsed.events
        self.remediation = parse_remediation(self.bundle.remediation_lines())
        self.truth = self.bundle.truth

    def scope(self, remediation=True, config=None):
        return scope(
            self.events,
            self.truth.seed_host,
            self.truth.seed_account,
            self.truth.since,
            config or Config(),
            self.remediation if remediation else None,
        )


@pytest.fixture(scope="session")
def scenario() -> Scenario:
    return Scenario()


@pytest.fixture(scope="session")
def temporal(scenario):
    return scenario.scope()


@pytest.fixture(scope="session")
def static(scenario):
    return static_scope(scenario.events, scenario.truth.seed_host)
