"""The sweep against the naive fixpoint oracle on random small instances."""

from __future__ import annotations

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from causalhops.model import POSSIBLE, Config, Event
from causalhops.oracle import naive_scope
from causalhops.sweep import run_pass, scope

HOSTS = ["h0", "h1", "h2", "h3", "h4", "h5", "h6"]
ACCOUNTS = ["a0", "a1", "a2", "a3"]


@st.composite
def instances(draw):
    count = draw(st.integers(min_value=0, max_value=15))
    times = draw(st.lists(st.integers(0, 12), min_size=count, max_size=count))
    events = []
    for index, when in enumerate(times, start=1):
        kind = draw(st.sampled_from(["net", "int", "rdp", "exp", "off"]))
        host = draw(st.sampled_from(HOSTS))
        account = draw(st.sampled_from(ACCOUNTS))
        lid = f"0x{draw(st.integers(0, 2))}"
        if kind == "exp":
            events.append(Event(index, 4648, when, host, account))
        elif kind == "off":
            events.append(Event(index, 4634, when, host, account, logon_id=lid))
        else:
            ltype = {"net": 3, "int": 2, "rdp": 10}[kind]
            source = host if ltype == 2 else draw(st.sampled_from(HOSTS + [None]))
            events.append(Event(index, 4624, when, host, account, ltype, lid, source))
    flag = draw(st.booleans())
    return events, Config(type3_exposes_credentials=flag)


SETTINGS = settings(
    max_examples=300,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)


@SETTINGS
@given(instances())
def test_sweep_equals_the_naive_oracle_including_earliest_times(instance):
    events, config = instance
    hosts, accounts = run_pass(events, "h0", "a0", 0, config)
    naive_hosts, naive_accounts = naive_scope(events, "h0", "a0", 0, config, seed=3)
    assert {n: (f.time, f.trigger) for n, f in hosts.items()} == naive_hosts
    assert {n: (f.time, f.trigger) for n, f in accounts.items()} == naive_accounts


@SETTINGS
@given(instances())
def test_relaxed_pass_equals_the_oracle_with_wildcards(instance):
    events, config = instance
    hosts, accounts = run_pass(events, "h0", "a0", 0, config, wildcard=True)
    naive_hosts, naive_accounts = naive_scope(events, "h0", "a0", 0, config, wildcard=True)
    assert {n: (f.time, f.trigger) for n, f in hosts.items()} == naive_hosts
    assert {n: (f.time, f.trigger) for n, f in accounts.items()} == naive_accounts


@SETTINGS
@given(instances())
def test_possible_never_overlaps_compromised_and_only_adds(instance):
    events, config = instance
    result = scope(events, "h0", "a0", 0, config)
    definite, _ = run_pass(events, "h0", "a0", 0, config)
    assert set(result.compromised_hosts()) == set(definite)
    assert not set(result.possible_hosts()) & set(definite)
    assert all(f.status == POSSIBLE for n, f in result.hosts.items() if n not in definite)
