"""Seeded environment and intrusion generator with ground truth.

The environment is 14 days at a 120-host professional-services firm: workstations
``ws001``-``ws100``, 16 servers, two domain controllers, two jump hosts, 60 users, 6 admins
and 3 service accounts. Baseline traffic is roughly 25,000 logons (users to file, app, SQL
and domain controller servers; helpdesk and admin RDP sessions; nightly backup, deploy and
antivirus service logons; a few 4648 events). DHCP moves ten workstation IPs between hosts
mid-period; the first is 10.20.1.57, which goes from ``ws031`` to ``ws077`` on day 6.

A planted intrusion starts on day 9 and the baseline is quiet around it on purpose: from the
first alert the compromised servers see no further interactive baseline logons, and the
phished user is away until the workstation is reimaged. That makes the ground truth exact.
Decoys that a static graph or a naive reading would trip over are included (see
``build_intrusion``).

The generator is deterministic for a given seed and uses no clock or locale.
"""

from __future__ import annotations

import csv
import io
import json
import random
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_SEED = 132
START_TS = int(datetime(2026, 3, 2, tzinfo=UTC).timestamp())  # day 1, a Monday
DAYS = 14
DOMAIN = "corp.example.org"

WORKSTATIONS = [f"ws{n:03d}" for n in range(1, 101)]
FILE_SERVERS = ["srv-file01", "srv-file02"]
APP_SERVERS = [f"srv-app{n:02d}" for n in range(1, 9)]
SQL_SERVERS = ["srv-sql01", "srv-sql02"]
OTHER_SERVERS = ["srv-bkp01", "srv-web01", "srv-mail01", "srv-print01"]
SERVERS = FILE_SERVERS + APP_SERVERS + SQL_SERVERS + OTHER_SERVERS
DCS = ["dc01", "dc02"]
JUMPS = ["jump01", "jump02"]
ALL_HOSTS = WORKSTATIONS + SERVERS + DCS + JUMPS
USERS = [f"u{n:03d}" for n in range(1, 61)]
ADMIN_DESKS = {
    "adm-hd01": "ws001",
    "adm-hd02": "ws002",
    "adm-dom01": "ws003",
    "adm-dom02": "ws004",
    "adm-sys01": "ws005",
    "adm-sys02": "ws006",
}
SERVICES = ["svc-backup", "svc-deploy", "svc-av"]
ADMIN_POOLS = {
    "adm-sys01": ["srv-app01", "srv-app02", "srv-app03", "srv-app04", "srv-file01", "srv-web01"],
    "adm-sys02": ["srv-app05", "srv-app06", "srv-app07", "srv-app08", "srv-sql01", "srv-sql02",
                  "srv-mail01", "srv-print01", "srv-file02"],
    "adm-dom01": ["jump01", "dc01"],
    "adm-dom02": ["jump02", "dc02"],
}  # fmt: skip

SEED_HOST = "ws042"
SEED_ACCOUNT = "u017"
GROUND_TRUTH_HOSTS = ("dc01", "jump01", "srv-app05", "srv-file02", "srv-sql01", "ws042")
GROUND_TRUTH_ACCOUNTS = ("adm-dom01", "adm-hd02", "u017")
UNRESOLVED_IP = "10.20.9.250"
MOVED_IP = "10.20.1.57"


def day_ts(day: int, hour: int = 0, minute: int = 0, second: int = 0) -> int:
    return START_TS + (day - 1) * 86400 + hour * 3600 + minute * 60 + second


def iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


SINCE = day_ts(9, 9, 10)
REIMAGE_TS = day_ts(11, 12, 0)
CLEANUP_TS = day_ts(12, 10, 0)


@dataclass(frozen=True)
class GroundTruth:
    seed_host: str
    seed_account: str
    since: int
    hosts: tuple[str, ...]
    accounts: tuple[str, ...]
    possible_hosts: tuple[str, ...]


@dataclass
class Bundle:
    """Everything the generator produces, in file-ready form."""

    seed: int
    events: list[dict]
    leases: list[tuple[str, str, int, int | None]]
    remediation: list[tuple[str, str, int]]
    truth: GroundTruth
    reassignments: int
    hosts: list[str] = field(default_factory=lambda: list(ALL_HOSTS))

    def event_lines(self) -> list[str]:
        return [json.dumps(e, sort_keys=True, separators=(",", ":")) for e in self.events]

    def lease_lines(self) -> list[str]:
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(["ip", "host", "lease_start", "lease_end"])
        for ip, host, start, end in self.leases:
            writer.writerow([ip, host, iso(start), iso(end) if end is not None else ""])
        return out.getvalue().splitlines()

    def remediation_lines(self) -> list[str]:
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(["action", "name", "time"])
        for action, name, when in self.remediation:
            writer.writerow([action, name, iso(when)])
        return out.getvalue().splitlines()

    def truth_dict(self) -> dict:
        t = self.truth
        return {
            "seed_host": t.seed_host,
            "seed_account": t.seed_account,
            "since": iso(t.since),
            "compromised_hosts": list(t.hosts),
            "captured_accounts": list(t.accounts),
            "possible_hosts": list(t.possible_hosts),
        }


def write_bundle(bundle: Bundle, directory: str | Path) -> dict[str, Path]:
    """Write events.jsonl, dhcp_leases.csv, remediation.csv and truth.json."""
    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    paths = {
        "events": target / "events.jsonl",
        "dhcp": target / "dhcp_leases.csv",
        "remediation": target / "remediation.csv",
        "truth": target / "truth.json",
    }
    paths["events"].write_text("\n".join(bundle.event_lines()) + "\n", encoding="utf-8")
    paths["dhcp"].write_text("\n".join(bundle.lease_lines()) + "\n", encoding="utf-8")
    paths["remediation"].write_text("\n".join(bundle.remediation_lines()) + "\n", encoding="utf-8")
    paths["truth"].write_text(
        json.dumps(bundle.truth_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return paths


# -- addressing ----------------------------------------------------------------------


class Addressing:
    """Static addresses plus DHCP reassignments, with the lease table they imply."""

    def __init__(self, rng: random.Random) -> None:
        self.history: dict[str, list[tuple[int, int | None, str]]] = {}
        for index, host in enumerate(WORKSTATIONS, start=1):
            self.history[host] = [(START_TS, None, f"10.20.1.{index + 26}")]
        for index, host in enumerate(SERVERS):
            self.history[host] = [(START_TS, None, f"10.20.2.{10 + index}")]
        for index, host in enumerate(DCS):
            self.history[host] = [(START_TS, None, f"10.20.3.{1 + index}")]
        for index, host in enumerate(JUMPS):
            self.history[host] = [(START_TS, None, f"10.20.3.{11 + index}")]
        self.reassignments = 0
        pairs = [("ws031", "ws077", day_ts(6, 2, 0))]
        fixed = {"ws031", "ws077", SEED_HOST, *ADMIN_DESKS.values()}
        pool = [h for h in WORKSTATIONS if h not in fixed]
        picked = rng.sample(pool, 18)
        for i in range(9):
            pairs.append((picked[2 * i], picked[2 * i + 1], day_ts(rng.randint(4, 12), 2, 0)))
        for donor, taker, when in pairs:
            self._reassign(donor, taker, when)

    def _reassign(self, donor: str, taker: str, when: int) -> None:
        donor_ip = self.history[donor][-1][2]
        taker_old = self.history[taker][-1][2]
        for host in (donor, taker):
            start, _, ip = self.history[host][-1]
            self.history[host][-1] = (start, when, ip)
        donor_number = int(donor[2:])
        self.history[donor].append((when, None, f"10.20.4.{donor_number}"))
        self.history[taker].append((when, None, donor_ip))
        self.reassignments += 1
        assert taker_old != donor_ip

    def ip_at(self, host: str, ts: int) -> str:
        for start, end, ip in self.history[host]:
            if start <= ts and (end is None or ts < end):
                return ip
        raise ValueError(f"{host} has no address at {ts}")

    def leases(self) -> list[tuple[str, str, int, int | None]]:
        rows = [
            (ip, host, start, end)
            for host, spans in self.history.items()
            for start, end, ip in spans
        ]
        return sorted(rows, key=lambda r: (r[0], r[2], r[1]))


# -- event drafting ------------------------------------------------------------------


@dataclass
class _Draft:
    time: int
    seq: int
    raw: dict
    source: str | None
    host: str
    account: str
    logon_type: int | None
    planted: bool


class _Log:
    def __init__(self, addressing: Addressing) -> None:
        self.addressing = addressing
        self.drafts: list[_Draft] = []
        self._lid = 0x1000
        self.planted = False

    def _add(self, ts, raw, source, host, account, logon_type):
        raw["TimeCreated"] = iso(ts)
        self.drafts.append(
            _Draft(ts, len(self.drafts), raw, source, host, account, logon_type, self.planted)
        )

    def logon(self, ts, host, account, logon_type, source, ip=None):
        self._lid += 1
        lid = f"0x{self._lid:x}"
        if logon_type == 2:
            address, name = "-", host.upper()
        else:
            address = ip or self.addressing.ip_at(source, ts)
            name = source.upper() if source else "-"
        raw = {
            "EventID": 4624,
            "Computer": f"{host}.{DOMAIN}",
            "TargetUserName": account,
            "TargetLogonId": lid,
            "LogonType": logon_type,
            "IpAddress": address,
            "WorkstationName": name,
        }
        self._add(ts, raw, source, host, account, logon_type)
        return lid

    def logoff(self, ts, host, account, lid, logon_type):
        raw = {
            "EventID": 4634 if logon_type == 3 else 4647,
            "Computer": f"{host}.{DOMAIN}",
            "TargetUserName": account,
            "TargetLogonId": lid,
            "LogonType": logon_type,
        }
        self._add(ts, raw, None, host, account, None)

    def explicit(self, ts, host, account, target):
        raw = {
            "EventID": 4648,
            "Computer": f"{host}.{DOMAIN}",
            "SubjectUserName": account,
            "TargetUserName": account,
            "TargetServerName": f"{target}.{DOMAIN}",
        }
        self._add(ts, raw, None, host, account, None)

    def session(self, start, end, host, account, logon_type, source):
        lid = self.logon(start, host, account, logon_type, source)
        self.logoff(end, host, account, lid, logon_type)


# -- baseline ------------------------------------------------------------------------


def build_baseline(rng: random.Random, log: _Log) -> None:
    backup_targets = [h for h in SERVERS + DCS + JUMPS if h != "srv-bkp01"]
    deploy_targets = APP_SERVERS[1:] + ["srv-sql01"]
    user_apps = {u: rng.sample(APP_SERVERS, 3) for u in USERS}
    for day in range(1, DAYS + 1):
        weekday = (day - 1) % 7 < 5
        night = day_ts(day, 1) + rng.randint(0, 1800)
        for index, target in enumerate(backup_targets):
            log.logon(night + index * 60 + rng.randint(0, 30), target, "svc-backup", 3, "srv-bkp01")
        av = day_ts(day, 2) + rng.randint(0, 600)
        for index, target in enumerate(WORKSTATIONS):
            log.logon(av + index * 20 + rng.randint(0, 15), target, "svc-av", 3, "srv-app08")
        if weekday:
            for window in (day_ts(day, 9), day_ts(day, 15)):
                for index, target in enumerate(deploy_targets):
                    t = window + index * 45 + rng.randint(0, 30)
                    log.logon(t, target, "svc-deploy", 3, "srv-app01")
        _baseline_users(rng, log, day, weekday, user_apps)
        if weekday:
            _baseline_admins(rng, log, day)


def _baseline_users(rng, log, day, weekday, user_apps) -> None:
    for number, user in enumerate(USERS, start=1):
        desk = f"ws{number + 25:03d}"
        if not (weekday or rng.random() < 0.1):
            continue
        start = day_ts(day) + 27000 + rng.randint(0, 7200)
        end = start + 8 * 3600 + rng.randint(0, 7200)

        def moment(start=start, end=end) -> int:
            return rng.randint(start + 60, end - 60)

        lid = log.logon(start, desk, user, 2, desk)
        for _ in range(rng.randint(18, 30)):
            server = FILE_SERVERS[0] if rng.random() < 0.65 else FILE_SERVERS[1]
            log.logon(moment(), server, user, 3, desk)
        for _ in range(rng.randint(3, 6)):
            log.logon(moment(), rng.choice(user_apps[user]), user, 3, desk)
        for _ in range(rng.randint(3, 5)):
            log.logon(moment(), rng.choice(SQL_SERVERS), user, 3, desk)
        for _ in range(rng.randint(2, 4)):
            log.logon(moment(), rng.choice(DCS), user, 3, desk)
        log.logoff(end, desk, user, lid, 2)


def _baseline_admins(rng, log, day) -> None:
    helpdesk_targets = [h for h in WORKSTATIONS if h not in ADMIN_DESKS.values()]
    for admin in ("adm-hd01", "adm-hd02"):
        desk = ADMIN_DESKS[admin]
        for _ in range(rng.randint(6, 10)):
            start = day_ts(day) + rng.randint(8 * 3600 + 1800, 17 * 3600)
            log.session(start, start + rng.randint(300, 2400), rng.choice(helpdesk_targets),
                        admin, 10, desk)  # fmt: skip
        for _ in range(rng.randint(2, 3)):
            log.logon(
                day_ts(day) + rng.randint(8 * 3600, 17 * 3600), rng.choice(DCS), admin, 3, desk
            )
        for _ in range(rng.randint(1, 2)):
            when = day_ts(day) + rng.randint(8 * 3600, 17 * 3600)
            log.explicit(when, desk, admin, rng.choice(helpdesk_targets))
    for admin, pool in ADMIN_POOLS.items():
        desk = ADMIN_DESKS[admin]
        count = rng.randint(4, 8) if admin.startswith("adm-sys") else rng.randint(2, 4)
        for _ in range(count):
            start = day_ts(day) + rng.randint(8 * 3600, 17 * 3600)
            log.session(start, start + rng.randint(600, 3600), rng.choice(pool), admin, 10, desk)
        if admin.startswith("adm-sys"):
            for _ in range(rng.randint(10, 20)):
                when = day_ts(day) + rng.randint(8 * 3600, 17 * 3600)
                log.logon(when, rng.choice(pool), admin, 3, desk)
        else:
            for _ in range(rng.randint(3, 6)):
                when = day_ts(day) + rng.randint(8 * 3600, 17 * 3600)
                log.logon(when, rng.choice(DCS), admin, 3, desk)


# -- intrusion -----------------------------------------------------------------------


def build_intrusion(log: _Log) -> None:
    """Plant the intrusion and its decoys.

    Real path: phish on ws042 (u017); helpdesk adm-hd02 RDPs into ws042 (captured); the
    attacker hops with adm-hd02 to srv-file02 and srv-app05; domain admin adm-dom01 opens a
    session on srv-file02 (captured); the attacker reaches jump01, srv-sql01 and dc01.

    Decoys: adm-hd02 logged on to srv-file02 on day 3, before any compromise; svc-backup
    makes network logons everywhere every night (baseline); a logon to srv-app07 from an IP
    with no lease; ws042 is reimaged on day 11 and u017 then logs on from it again.
    """
    log.planted = True
    log.session(day_ts(3, 10, 15), day_ts(3, 10, 40), "srv-file02", "adm-hd02", 10, "ws002")
    log.logon(day_ts(9, 8, 41), "ws042", "u017", 2, "ws042")
    log.session(day_ts(9, 10, 5, 12), day_ts(9, 10, 48), "ws042", "adm-hd02", 10, "ws002")
    log.session(day_ts(9, 10, 30, 7), day_ts(9, 10, 52), "srv-file02", "adm-hd02", 10, "ws042")
    log.logon(day_ts(9, 10, 38, 41), "srv-app05", "adm-hd02", 3, "ws042")
    log.session(day_ts(9, 11, 15, 30), day_ts(9, 12, 25), "srv-file02", "adm-dom01", 10, "ws003")
    log.session(day_ts(9, 12, 0, 22), day_ts(9, 12, 30), "jump01", "adm-dom01", 10, "srv-file02")
    log.logon(day_ts(9, 12, 20, 3), "srv-sql01", "adm-dom01", 3, "jump01")
    log.session(day_ts(9, 13, 5, 11), day_ts(9, 13, 40), "dc01", "adm-dom01", 10, "srv-sql01")
    log.logon(day_ts(10, 15, 20, 9), "srv-app07", "adm-hd02", 3, None, ip=UNRESOLVED_IP)
    log.logon(day_ts(11, 13, 30), "ws042", "u017", 2, "ws042")
    log.logon(day_ts(11, 14, 2, 17), "srv-app03", "u017", 3, "ws042")
    log.planted = False


def _quiet(draft: _Draft) -> bool:
    """True when a baseline draft would disturb the planted ground truth."""
    if draft.planted or draft.time < SINCE:
        return False
    intrusion_servers = {"srv-file02", "srv-app05", "jump01", "srv-sql01", "dc01", "srv-app07"}
    if draft.source in intrusion_servers:
        return True
    if draft.logon_type in (2, 10) and draft.host in intrusion_servers:
        return True
    if draft.time < REIMAGE_TS:
        if draft.host == SEED_HOST and draft.logon_type in (2, 10):
            return True
        if draft.account == SEED_ACCOUNT and draft.time >= day_ts(9):
            return True
    return False


def generate(seed: int = DEFAULT_SEED) -> Bundle:
    rng = random.Random(seed)
    addressing = Addressing(rng)
    log = _Log(addressing)
    build_baseline(rng, log)
    build_intrusion(log)
    drafts = sorted((d for d in log.drafts if not _quiet(d)), key=lambda d: (d.time, d.seq))
    events = []
    for record_id, draft in enumerate(drafts, start=1):
        raw = dict(draft.raw)
        raw["EventRecordID"] = record_id
        events.append(raw)
    remediation = [("reimage", SEED_HOST, REIMAGE_TS)]
    remediation += [
        ("reimage", host, CLEANUP_TS + 600 * i)
        for i, host in enumerate(("srv-file02", "srv-app05", "jump01", "srv-sql01", "dc01"))
    ]
    remediation += [("reset", account, day_ts(12, 9)) for account in GROUND_TRUTH_ACCOUNTS]
    truth = GroundTruth(
        SEED_HOST, SEED_ACCOUNT, SINCE, GROUND_TRUTH_HOSTS, GROUND_TRUTH_ACCOUNTS, ("srv-app07",)
    )
    return Bundle(seed, events, addressing.leases(), remediation, truth, addressing.reassignments)
