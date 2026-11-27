from __future__ import annotations

import json
import re

import pytest

from causalhops import synth
from causalhops.cli import main
from causalhops.ingest import IngestError
from causalhops.model import format_time
from causalhops.remediation import parse_remediation


def clean(text: str) -> str:
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    return re.sub(r"[ \t]+", " ", text)


@pytest.fixture(scope="module")
def files(tmp_path_factory):
    out = tmp_path_factory.mktemp("data")
    assert main(["synth", "--out", str(out)]) == 0
    return out


def base(files, *extra):
    return [
        "--events", str(files / "events.jsonl"),
        "--dhcp", str(files / "dhcp_leases.csv"),
        "--seed-host", synth.SEED_HOST,
        "--seed-account", synth.SEED_ACCOUNT,
        "--since", format_time(synth.SINCE),
        *extra,
    ]  # fmt: skip


def test_scope_json_lists_the_ground_truth(files, capsys):
    args = ["scope", *base(files, "--remediation", str(files / "remediation.csv"), "--json")]
    assert main(args) == 0
    data = json.loads(capsys.readouterr().out)
    assert [h["name"] for h in data["compromised_hosts"]][0] == "ws042"
    assert {h["name"] for h in data["compromised_hosts"]} == set(synth.GROUND_TRUTH_HOSTS)
    assert {a["name"] for a in data["captured_accounts"]} == set(synth.GROUND_TRUTH_ACCOUNTS)
    assert [h["name"] for h in data["possible_hosts"]] == ["srv-app07"]
    assert data["static"]["hosts"] >= 100


def test_scope_text_output(files, capsys):
    assert main(["scope", *base(files, "--remediation", str(files / "remediation.csv"))]) == 0
    out = clean(capsys.readouterr().out)
    assert "dc01" in out and "srv-app07" in out and "adm-dom01" in out


def test_why_prints_the_witness_chain(files, capsys):
    args = ["why", "dc01", *base(files, "--remediation", str(files / "remediation.csv"))]
    assert main(args) == 0
    out = clean(capsys.readouterr().out)
    assert "dc01 (host): compromised" in out
    assert "hop srv-sql01 -> dc01 as adm-dom01" in out
    assert out.index("capture adm-hd02") < out.index("hop ws042 -> srv-file02")


def test_why_possible_host_names_the_source_ip(files, capsys):
    args = ["why", "srv-app07", *base(files, "--remediation", str(files / "remediation.csv"))]
    assert main(args) == 0
    out = clean(capsys.readouterr().out)
    assert "possible" in out and synth.UNRESOLVED_IP in out


def test_why_account_and_unreached_host(files, capsys):
    remediation = ["--remediation", str(files / "remediation.csv")]
    assert main(["why", "adm-dom01", *base(files, *remediation)]) == 0
    assert "adm-dom01 (account): compromised" in clean(capsys.readouterr().out)
    assert main(["why", "ws001", *base(files, *remediation)]) == 0
    assert "not reached" in clean(capsys.readouterr().out)


def test_why_unknown_name_is_an_error(files, capsys):
    assert main(["why", "no-such-host", *base(files)]) == 2
    assert "appears in no event" in capsys.readouterr().err


def test_unknown_seed_host_is_an_error(files, capsys):
    args = base(files)
    args[args.index("--seed-host") + 1] = "no-such-host"
    for command in ("scope", "compare"):
        assert main([command, *args]) == 2
        assert "appears in no event" in capsys.readouterr().err


def test_compare_table(files, capsys):
    args = ["compare", *base(files, "--remediation", str(files / "remediation.csv"))]
    assert main(args) == 0
    out = clean(capsys.readouterr().out)
    assert re.search(r"static graph \(undirected BFS\) 120 \d+", out)
    assert re.search(r"temporal: compromised 6 3", out)


def test_type3_flag_changes_the_captured_accounts(files, capsys):
    remediation = ["--remediation", str(files / "remediation.csv")]
    assert main(["scope", *base(files, *remediation, "--json")]) == 0
    plain = json.loads(capsys.readouterr().out)
    flag = "--type3-exposes-credentials"
    assert main(["scope", *base(files, *remediation, flag, "--json")]) == 0
    flagged = json.loads(capsys.readouterr().out)
    assert "svc-backup" not in {a["name"] for a in plain["captured_accounts"]}
    assert "svc-backup" in {a["name"] for a in flagged["captured_accounts"]}


def test_demo_matches_ground_truth(capsys):
    assert main(["demo"]) == 0
    out = clean(capsys.readouterr().out)
    assert "temporal scope matches the planted intrusion: 6 hosts, 3 accounts" in out
    assert "dc01 (host): compromised" in out


def test_demo_json(capsys):
    assert main(["demo", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["matches_ground_truth"] is True
    assert data["why_dc01"]["status"] == "compromised"


def test_missing_file_is_a_clean_error(files, capsys):
    args = ["scope", *base(files)]
    args[args.index("--events") + 1] = str(files / "missing.jsonl")
    assert main(args) == 2
    assert capsys.readouterr().err.startswith("error:")


def test_remediation_csv_parsing_and_errors():
    parsed = parse_remediation(
        [
            "action,name,time",
            "reset,CORP\\Adm-Dom01,2026-03-12T10:00:00Z",
            "reimage,WS042.corp.test,2026-03-11T12:00:00Z",
        ]
    )
    assert [(a.action, a.name) for a in parsed.actions] == [
        ("reimage", "ws042"),
        ("reset", "adm-dom01"),
    ]
    with pytest.raises(IngestError, match="unknown action"):
        parse_remediation(["action,name,time", "wipe,x,2026-03-12T10:00:00Z"])
    with pytest.raises(IngestError, match="columns"):
        parse_remediation(["name,time", "x,2026"])
