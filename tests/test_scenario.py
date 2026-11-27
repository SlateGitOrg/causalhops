"""Acceptance tests on the seeded scenario (seed 132)."""

from __future__ import annotations

import random

from causalhops import synth
from causalhops.ingest import parse_events
from causalhops.model import COMPROMISED, POSSIBLE, Config, format_time, parse_time
from causalhops.report import render_why
from causalhops.sweep import scope
from causalhops.validate import WitnessValidator

DAY = 86400


def test_scenario_size_and_shape(scenario):
    assert len(scenario.bundle.hosts) == 120
    assert 24_000 <= scenario.parsed.stats.logons <= 27_000
    assert scenario.bundle.reassignments == 10
    span = max(e.time for e in scenario.events) - min(e.time for e in scenario.events)
    assert 13 * DAY <= span <= 14 * DAY


def test_temporal_scope_equals_ground_truth(scenario, temporal):
    assert set(temporal.compromised_hosts()) == set(synth.GROUND_TRUTH_HOSTS)
    assert len(temporal.compromised_hosts()) == 6
    assert set(temporal.captured_accounts()) == set(synth.GROUND_TRUTH_ACCOUNTS)
    assert len(temporal.captured_accounts()) == 3
    assert temporal.possible_hosts() == ("srv-app07",)


def test_static_scope_over_scopes(static, temporal):
    assert len(static.hosts) >= 100
    assert len(static.hosts) > 15 * len(temporal.compromised_hosts())


def test_file02_is_compromised_by_the_planted_hop_not_the_day3_decoy(scenario, temporal):
    when = temporal.hosts["srv-file02"].time
    assert when >= synth.SINCE
    assert synth.day_ts(9) <= when < synth.day_ts(10)
    decoys = [
        e
        for e in scenario.events
        if e.host == "srv-file02" and e.account == "adm-hd02" and e.time < synth.day_ts(4)
    ]
    assert decoys, "the day-3 decoy logon must exist in the data"
    assert all(e.time < synth.SINCE for e in decoys)
    finding = temporal.hosts["srv-file02"]
    assert finding.time == parse_time("2026-03-10T10:30:07Z")
    hop = finding.witness[-1]
    assert (hop.kind, hop.event_id, hop.host, hop.account) == (
        "hop",
        16458,
        "srv-file02",
        "adm-hd02",
    )


def test_svc_backup_is_not_captured_and_carries_nobody(scenario, temporal):
    assert "svc-backup" not in temporal.accounts
    for finding in temporal.hosts.values():
        assert all(step.account != "svc-backup" for step in finding.witness)


def temporal_accounts(scenario):
    return scenario.scope().captured_accounts()


def test_type3_assumption_is_load_bearing(scenario):
    flagged = scenario.scope(config=Config(type3_exposes_credentials=True))
    assert flagged.account_status("svc-backup") == COMPROMISED
    assert flagged.captured_accounts() != temporal_accounts(scenario)
    # the flag widens the captured accounts a lot, but not the compromised hosts
    assert len(flagged.captured_accounts()) == 68
    assert set(flagged.compromised_hosts()) == set(synth.GROUND_TRUTH_HOSTS)


def test_srv_app07_is_possible_and_names_the_unresolved_ip(temporal):
    finding = temporal.hosts["srv-app07"]
    assert finding.status == POSSIBLE
    assert "srv-app07" not in temporal.compromised_hosts()
    text = render_why("srv-app07", finding)
    assert synth.UNRESOLVED_IP in text
    assert "no lease" in text


def test_remediation_blocks_the_day11_outbound_logon(scenario):
    outbound = [
        e
        for e in scenario.events
        if e.source == "ws042" and e.kind == "logon" and e.time > synth.REIMAGE_TS
    ]
    assert outbound, "the post-reimage outbound logon must exist in the data"
    target = outbound[0]
    with_fix = scenario.scope(remediation=True)
    without = scenario.scope(remediation=False)
    assert with_fix.host_status(target.host) != COMPROMISED
    assert without.host_status(target.host) == COMPROMISED
    assert set(without.compromised_hosts()) > set(with_fix.compromised_hosts())


def test_dhcp_reassignment_resolves_by_time(scenario):
    leases = scenario.leases
    reassigned = synth.day_ts(6, 2)
    assert leases.resolve(synth.MOVED_IP, reassigned - 5 * DAY) == "ws031"
    assert leases.resolve(synth.MOVED_IP, reassigned - 1) == "ws031"
    assert leases.resolve(synth.MOVED_IP, reassigned + DAY) == "ws077"
    assert leases.resolve(synth.UNRESOLVED_IP, synth.day_ts(10)) is None


def test_every_witness_chain_passes_the_independent_validator(scenario, temporal):
    validator = WitnessValidator(
        scenario.events,
        scenario.truth.seed_host,
        scenario.truth.seed_account,
        scenario.truth.since,
        Config(),
        scenario.remediation,
    )
    findings = list(temporal.hosts.values()) + list(temporal.accounts.values())
    assert len(findings) == 10
    for finding in findings:
        assert validator.check(finding) == [], finding.name
        hops = [s for s in finding.witness if s.kind == "hop"]
        times = [s.time for s in hops]
        assert times == sorted(set(times))


def test_validator_rejects_a_forged_chain(scenario, temporal):
    validator = WitnessValidator(
        scenario.events,
        scenario.truth.seed_host,
        scenario.truth.seed_account,
        scenario.truth.since,
        Config(),
        scenario.remediation,
    )
    real = temporal.hosts["dc01"]
    hops = [s for s in real.witness if s.kind == "hop"]
    # Drop the capture that made adm-dom01 usable: the later hops lose their account.
    forged = type(real)(
        real.name,
        real.kind,
        real.status,
        real.time,
        real.trigger,
        tuple(s for s in real.witness if s.kind != "capture"),
    )
    assert len(hops) >= 4
    problems = validator.check(forged)
    assert any("not captured" in p for p in problems)


def test_output_is_identical_under_shuffled_input(scenario, temporal):
    lines = scenario.bundle.event_lines()
    random.Random(5).shuffle(lines)
    shuffled = parse_events(lines, scenario.leases).events
    result = scope(
        shuffled,
        scenario.truth.seed_host,
        scenario.truth.seed_account,
        scenario.truth.since,
        Config(),
        scenario.remediation,
    )
    assert result.hosts == temporal.hosts
    assert result.accounts == temporal.accounts


def test_generator_is_deterministic():
    first = synth.generate(132)
    second = synth.generate(132)
    assert first.event_lines() == second.event_lines()
    assert synth.generate(7).event_lines() != first.event_lines()
    assert format_time(synth.SINCE) == "2026-03-10T09:10:00Z"
