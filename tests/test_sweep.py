import random

from causalhops import sweep
from causalhops.model import COMPROMISED, NOT_REACHED, POSSIBLE, Config
from causalhops.remediation import Action, Remediation
from tests.helpers import explicit, logoff, logon


def run(events, since=0, config=None, remediation=None, seed=("a", "x")):
    return sweep.scope(events, seed[0], seed[1], since, config, remediation)


def test_a_hop_needs_the_source_compromised_and_the_account_captured():
    events = [logon(1, 10, "b", "x", 3, "a"), logon(2, 20, "c", "x", 3, "b")]
    result = run(events)
    assert result.compromised_hosts() == ("a", "b", "c")
    assert result.hosts["c"].time == 20


def test_logon_before_the_source_was_compromised_does_not_carry_the_attacker():
    events = [logon(1, 10, "c", "x", 3, "b"), logon(2, 20, "b", "x", 3, "a")]
    assert run(events).host_status("c") == NOT_REACHED


def test_logon_with_an_account_not_yet_captured_does_not_propagate():
    events = [
        logon(1, 10, "b", "y", 3, "a"),
        logon(2, 20, "a", "y", 2),  # y is on a only now, as an interactive session
        logon(3, 30, "c", "y", 3, "a"),
    ]
    result = run(events)
    assert result.host_status("b") == NOT_REACHED
    assert result.host_status("c") == COMPROMISED


def test_capture_must_be_strictly_before_the_hop():
    events = [logon(1, 10, "a", "y", 2), logon(2, 10, "b", "y", 3, "a")]
    assert run(events, since=5).host_status("b") == NOT_REACHED
    events = [logon(1, 10, "a", "y", 2), logon(2, 11, "b", "y", 3, "a")]
    assert run(events, since=5).host_status("b") == COMPROMISED


def test_source_compromised_at_the_same_second_cannot_carry_the_attacker():
    events = [logon(1, 10, "b", "x", 3, "a"), logon(2, 10, "c", "x", 3, "b")]
    assert run(events).host_status("c") == NOT_REACHED


def test_session_open_at_compromise_time_is_captured_at_that_moment():
    events = [
        logon(1, 5, "b", "y", 10, "z", lid="0x1"),
        logon(2, 10, "b", "x", 3, "a"),
        logoff(3, 50, "b", "y", "0x1"),
    ]
    result = run(events)
    assert result.accounts["y"].time == 10


def test_session_closed_before_compromise_is_not_captured():
    events = [
        logon(1, 5, "b", "y", 10, "z", lid="0x1"),
        logoff(2, 8, "b", "y", "0x1"),
        logon(3, 10, "b", "x", 3, "a"),
    ]
    assert "y" not in run(events).accounts


def test_session_starting_on_a_compromised_host_is_captured_at_logon():
    events = [logon(1, 10, "b", "x", 3, "a"), logon(2, 30, "b", "y", 10, "z", lid="0x9")]
    assert run(events).accounts["y"].time == 30


def test_network_logon_exposes_nothing_unless_the_flag_is_set():
    events = [logon(1, 10, "b", "x", 3, "a"), logon(2, 30, "b", "svc", 3, "q")]
    assert "svc" not in run(events).accounts
    flagged = run(events, config=Config(type3_exposes_credentials=True))
    assert flagged.accounts["svc"].time == 30


def test_explicit_credentials_on_a_compromised_host_capture_the_account():
    events = [
        explicit(1, 5, "b", "late"),
        logon(2, 10, "b", "x", 3, "a"),
        explicit(3, 20, "b", "k"),
    ]
    result = run(events)
    assert result.accounts["k"].time == 20
    assert "late" not in result.accounts  # used on b before b was compromised


def test_ties_are_resolved_by_event_id():
    # Logoff and compromise share a timestamp; the lower event id happens first.
    close_first = [
        logon(1, 5, "b", "y", 10, "z", lid="0x1"),
        logoff(2, 10, "b", "y", "0x1"),
        logon(3, 10, "b", "x", 3, "a"),
    ]
    compromise_first = [
        logon(1, 5, "b", "y", 10, "z", lid="0x1"),
        logon(2, 10, "b", "x", 3, "a"),
        logoff(3, 10, "b", "y", "0x1"),
    ]
    assert "y" not in run(close_first).accounts
    assert run(compromise_first).accounts["y"].time == 10


def test_unresolved_source_is_possible_and_possible_only_propagates_as_possible():
    events = [
        logon(1, 10, "b", "x", 3, None, ip="9.9.9.9"),
        logon(2, 20, "c", "x", 3, "b"),
        logon(3, 30, "d", "x", 3, "c"),
    ]
    result = run(events)
    assert result.possible_hosts() == ("b", "c", "d")
    assert result.compromised_hosts() == ("a",)
    assert result.hosts["b"].witness[-1].source_ip == "9.9.9.9"


def test_a_definite_host_is_never_downgraded_by_the_relaxed_pass():
    events = [logon(1, 10, "b", "x", 3, None, ip="9.9.9.9"), logon(2, 20, "b", "x", 3, "a")]
    result = run(events)
    assert result.host_status("b") == COMPROMISED
    assert result.hosts["b"].time == 20
    assert result.possible_hosts() == ()


def test_unresolved_source_still_needs_a_captured_account():
    events = [logon(1, 10, "b", "nobody", 3, None, ip="9.9.9.9")]
    assert run(events).host_status("b") == NOT_REACHED


def test_reimage_stops_the_old_state_from_propagating():
    events = [logon(1, 10, "b", "x", 3, "a"), logon(2, 30, "c", "x", 3, "a")]
    plain = run(events)
    cleaned = run(events, remediation=Remediation((Action(20, "reimage", "a"),)))
    assert plain.host_status("c") == COMPROMISED
    assert cleaned.host_status("c") == NOT_REACHED
    assert cleaned.host_status("b") == COMPROMISED  # earlier findings are kept


def test_reset_voids_the_captured_account_and_its_open_sessions():
    events = [logon(1, 10, "b", "x", 3, "a"), logon(2, 30, "c", "x", 3, "b")]
    cleaned = run(events, remediation=Remediation((Action(20, "reset", "x"),)))
    assert cleaned.host_status("c") == NOT_REACHED
    sessions = [logon(1, 5, "b", "y", 10, "z", lid="0x1"), logon(2, 10, "b", "x", 3, "a")]
    voided = run(sessions, remediation=Remediation((Action(7, "reset", "y"),)))
    assert "y" in run(sessions).accounts and "y" not in voided.accounts


def test_reimaged_host_can_be_compromised_again():
    events = [logon(1, 10, "b", "x", 3, "a"), logon(2, 40, "c", "x", 3, "b")]
    remediation = Remediation((Action(20, "reimage", "b"),))
    assert run(events, remediation=remediation).host_status("c") == NOT_REACHED
    again = events[:1] + [logon(5, 30, "b", "x", 3, "a")] + events[1:]
    assert run(again, remediation=remediation).host_status("c") == COMPROMISED


def test_output_does_not_depend_on_input_order():
    rng = random.Random(7)
    events = [
        logon(1, 10, "b", "x", 3, "a"),
        logon(2, 12, "b", "y", 10, "z", lid="0x1"),
        logon(3, 20, "c", "y", 3, "b"),
        logon(4, 20, "d", "x", 3, "b"),
        logoff(5, 25, "b", "y", "0x1"),
    ]
    baseline = run(events)
    for _ in range(10):
        shuffled = events[:]
        rng.shuffle(shuffled)
        again = run(shuffled)
        assert {n: (f.time, f.trigger, f.witness) for n, f in again.hosts.items()} == {
            n: (f.time, f.trigger, f.witness) for n, f in baseline.hosts.items()
        }


def test_possible_status_label():
    events = [logon(1, 10, "b", "x", 3, None, ip="9.9.9.9")]
    assert run(events).hosts["b"].status == POSSIBLE
