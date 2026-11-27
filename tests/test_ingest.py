import json

import pytest

from causalhops.ingest import IngestError, parse_events, parse_leases
from causalhops.model import parse_time

LEASES = parse_leases(
    [
        "ip,host,lease_start,lease_end",
        "10.0.0.5,WS-A,2026-01-01T00:00:00Z,2026-01-03T00:00:00Z",
        "10.0.0.5,ws-b.corp.test,2026-01-03T00:00:00Z,",
        "10.0.0.9,srv1,2026-01-01T00:00:00Z,",
    ]
)


def line(**kw):
    base = {"EventID": 4624, "EventRecordID": 1, "TimeCreated": "2026-01-02T10:00:00Z"}
    base.update({"Computer": "SRV1.corp.test", "TargetUserName": "Alice", "LogonType": 3})
    base.update(kw)
    return json.dumps(base)


def one(**kw):
    return parse_events([line(**kw)], LEASES).events[0]


def test_logon_is_normalised_and_source_resolved_by_ip():
    event = one(IpAddress="10.0.0.5", TargetLogonId="0xABC", WorkstationName="IGNORED")
    assert (event.host, event.account, event.logon_type) == ("srv1", "alice", 3)
    assert (event.source, event.source_ip, event.logon_id) == ("ws-a", "10.0.0.5", "0xabc")


def test_lease_boundaries_start_inclusive_end_exclusive():
    assert LEASES.resolve("10.0.0.5", parse_time("2026-01-02T23:59:59Z")) == "ws-a"
    assert LEASES.resolve("10.0.0.5", parse_time("2026-01-03T00:00:00Z")) == "ws-b"
    assert LEASES.resolve("10.0.0.5", parse_time("2025-12-31T23:59:59Z")) is None
    assert LEASES.resolve("10.9.9.9", 0) is None


def test_overlapping_leases_prefer_the_latest_start():
    table = parse_leases(
        [
            "ip,host,lease_start,lease_end",
            "1.1.1.1,old,2026-01-01T00:00:00Z,",
            "1.1.1.1,new,2026-01-02T00:00:00Z,",
        ]
    )
    assert table.resolve("1.1.1.1", parse_time("2026-01-02T00:00:01Z")) == "new"
    assert table.resolve("1.1.1.1", parse_time("2026-01-01T12:00:00Z")) == "old"


def test_ip_without_a_lease_leaves_the_source_unresolved():
    parsed = parse_events([line(IpAddress="10.0.0.77")], LEASES)
    event = parsed.events[0]
    assert event.source is None and event.source_ip == "10.0.0.77"
    assert parsed.stats.unresolved_sources == 1


def test_workstation_name_is_the_fallback_when_there_is_no_ip():
    event = one(IpAddress="-", WorkstationName="WS-Z")
    assert (event.source, event.source_ip) == ("ws-z", None)


def test_interactive_console_logon_is_local():
    event = one(LogonType=2, IpAddress="-")
    assert event.source == event.host == "srv1"


def test_ignored_logon_types_codes_and_accounts_are_counted():
    lines = [
        line(EventRecordID=1, LogonType=5),
        line(EventRecordID=2, LogonType=9),
        line(EventRecordID=3, EventID=4672),
        line(EventRecordID=4, TargetUserName="SRV1$"),
        line(EventRecordID=5, TargetUserName="ANONYMOUS LOGON"),
        line(EventRecordID=6, IpAddress="10.0.0.9"),
    ]
    parsed = parse_events(lines, LEASES)
    stats = parsed.stats
    assert [e.event_id for e in parsed.events] == [6]
    assert (stats.ignored_logon_type, stats.ignored_code, stats.ignored_account) == (2, 1, 2)


def test_explicit_credentials_and_logoff_events():
    explicit = one(EventID=4648, TargetUserName="CORP\\Bob", TargetServerName="DB1.corp.test")
    assert (explicit.code, explicit.host, explicit.account, explicit.peer) == (
        4648,
        "srv1",
        "bob",
        "db1",
    )
    off = one(EventID=4647, TargetLogonId="0x1F")
    assert (off.kind, off.logon_id) == ("logoff", "0x1f")


def test_events_are_sorted_by_time_then_event_id():
    lines = [
        line(EventRecordID=9, TimeCreated="2026-01-02T10:00:00Z"),
        line(EventRecordID=3, TimeCreated="2026-01-02T10:00:01Z"),
        line(EventRecordID=5, TimeCreated="2026-01-02T10:00:00Z"),
    ]
    assert [e.event_id for e in parse_events(lines, LEASES).events] == [5, 9, 3]


def test_time_zone_offsets_and_naive_times():
    assert parse_time("2026-01-02T12:00:00+02:00") == parse_time("2026-01-02T10:00:00Z")
    assert parse_time("2026-01-02T10:00:00") == parse_time("2026-01-02T10:00:00Z")


@pytest.mark.parametrize(
    ("text", "needle"),
    [
        ("{not json", "line 1: invalid JSON"),
        ("[1]", "expected a JSON object"),
        (json.dumps({"EventID": 4624}), "missing field EventRecordID"),
        (line(LogonType="x"), "bad LogonType"),
        (line(EventRecordID=-4), "must not be negative"),
        (line(TimeCreated="yesterday"), "line 1"),
        (line(EventID=4647), "missing field TargetLogonId"),
    ],
)
def test_malformed_input_names_the_line(text, needle):
    with pytest.raises(IngestError, match=needle):
        parse_events([text], LEASES)


def test_duplicate_record_ids_are_rejected():
    with pytest.raises(IngestError, match="duplicate EventRecordID 1"):
        parse_events([line(), line()], LEASES)


def test_lease_csv_errors():
    with pytest.raises(IngestError, match="needs the columns"):
        parse_leases(["ip,host", "1.1.1.1,a"])
    with pytest.raises(IngestError, match="row 2"):
        parse_leases(["ip,host,lease_start,lease_end", "1.1.1.1,a,never,"])
