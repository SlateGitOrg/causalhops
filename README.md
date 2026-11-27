# causalhops

[![CI](https://github.com/SlateGitOrg/causalhops/actions/workflows/ci.yml/badge.svg)](https://github.com/SlateGitOrg/causalhops/actions/workflows/ci.yml)

![causalhops](assets/hero.png)

causalhops scopes lateral movement from Windows Security logs. It follows only logons that an
attacker could have used: the source host had to be compromised, and the account had to be
captured, strictly before the logon. The result is the set of hosts that were reachable, each with
a witness chain of event ids, next to the much larger set a static "who logged on where" graph
produces. It is a Python 3.12 package with no runtime dependencies and a `causalhops` command.

## The problem

After ransomware operators reach a domain controller, responders must decide which machines to
rebuild and which accounts to reset. A static graph of logons from Windows Security events connects
almost every host to patient zero through admin and service accounts, so it says rebuild
everything. Reading logons by hand misses hops. Neither respects time or credentials: a logon from
B to C before B was compromised could not have carried the attacker, and neither could a logon with
an account the attacker had not yet captured.

causalhops computes earliest-arrival reachability on the temporal logon graph. The data in this
repository is synthetic: a seeded generator (`causalhops.synth`) writes 14 days of events for a
120-host network with a planted intrusion, decoys and ground truth.

## How it works

```mermaid
flowchart LR
    EV["Security events<br/>4624 / 4648 / 4634 / 4647 (JSONL)"] --> ING["ingest<br/>resolve each logon to a hop"]
    DH["DHCP leases<br/>(CSV)"] --> ING
    ING --> SW["sweep<br/>time-ordered, by time then event id<br/>compromised hosts, captured accounts,<br/>open interactive sessions"]
    RM["remediation CSV<br/>reimage / reset times"] -.-> SW
    SW --> SC["three-valued scope<br/>compromised / possible / not reached<br/>+ witness chains"]
    SC --> VAL["independent validator<br/>re-checks every chain"]
    ING --> ST["static graph baseline<br/>undirected BFS"]
    ST --> CMP["compare"]
    SC --> CMP
```

1. `ingest` parses 4624 logons (types 2, 3 and 10), 4648 explicit credentials and 4634/4647
   logoffs. A logon's `IpAddress` is resolved to a host through the DHCP lease table at the time of
   the logon, so a reassigned address resolves to whichever host held it then. `WorkstationName`
   is the fallback only when the event has no IP (`-` or empty): a logon whose IP has no lease
   stays unresolved even if a `WorkstationName` is present, and a logon with neither is unresolved
   too.
2. `sweep` sorts events by `(time, event_id)` and makes one pass. A hop propagates only if its
   source was compromised and its account captured strictly before it. An account is captured when
   it has an interactive session (type 2 or 10, from its 4624 to its logoff) on a compromised host
   at or after the compromise, or uses explicit credentials (4648) there. Network logons (type 3)
   expose nothing unless `--type3-exposes-credentials` is set.
3. A logon whose source cannot be placed (its IP had no lease, or it has no IP and no
   workstation name) is unresolved. On real exports, where such logons are common, this makes the
   `possible` set noisy. A second, relaxed pass treats it as if it
   came from a compromised host. Anything only the relaxed pass reaches is `possible`, and
   `possible` never feeds the definite pass.
4. `remediation` merges host reimage and account reset times into the same timeline. After them the
   old state no longer propagates.
5. `validate` replays each witness chain against the raw events without using the sweep.
6. `static` computes the naive scope on the same events for comparison.

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# the end-to-end demo on the seeded scenario
.venv/bin/causalhops demo

# write the scenario files, then scope them
.venv/bin/causalhops synth --out data
.venv/bin/causalhops compare --events data/events.jsonl --dhcp data/dhcp_leases.csv \
    --remediation data/remediation.csv --seed-host ws042 --seed-account u017 \
    --since 2026-03-10T09:10:00Z
.venv/bin/causalhops why dc01 --events data/events.jsonl --dhcp data/dhcp_leases.csv \
    --remediation data/remediation.csv --seed-host ws042 --seed-account u017 \
    --since 2026-03-10T09:10:00Z

.venv/bin/python -m pytest -q
```

Commands: `scope` (compromised and possible hosts and accounts), `why <host-or-account>` (witness
chain), `compare` (static versus temporal), `demo` and `synth`. Every analysis command takes
`--json`.

Input formats. Events are one JSON object per line with `EventID`, `EventRecordID`, `TimeCreated`,
`Computer`, `TargetUserName`, `LogonType`, `IpAddress`, `WorkstationName` and `TargetLogonId` as in
the Windows Security log. DHCP leases are `ip,host,lease_start,lease_end` with an empty end for an
open lease. Remediation is `action,name,time` with `reimage` (a host) or `reset` (an account).

## Example output

Output of `causalhops demo` (seed 132):

```text
causalhops demo (seed 132)
data: 14 days, 120 hosts, 25,296 logon events, 140 DHCP leases, 10 IP reassignments
remediation: 6 reimages, 3 account resets
seed: host ws042, account u017, since 2026-03-10T09:10:00Z

static vs temporal scope (seed ws042 / u017, since 2026-03-10T09:10:00Z)

scope                          hosts  accounts
static graph (undirected BFS)    120        69
temporal: compromised              6         3
temporal: possible                 1         0
static minus temporal            113        66

temporal scope matches the planted intrusion: 6 hosts, 3 accounts

dc01 (host): compromised at 2026-03-10T13:05:11Z
   1. 2026-03-10T09:10:00Z  seed: host ws042 is compromised
   2. 2026-03-10T10:05:12Z  capture adm-hd02: type 10 remote interactive session on compromised ws042 (4624 event 16337)
   3. 2026-03-10T10:30:07Z  hop ws042 -> srv-file02 as adm-hd02, type 10 remote interactive (4624 event 16458)
   4. 2026-03-10T11:15:30Z  capture adm-dom01: type 10 remote interactive session on compromised srv-file02 (4624 event 16647)
   5. 2026-03-10T12:00:22Z  hop srv-file02 -> jump01 as adm-dom01, type 10 remote interactive (4624 event 16863)
   6. 2026-03-10T12:20:03Z  hop jump01 -> srv-sql01 as adm-dom01, type 3 network (4624 event 16944)
   7. 2026-03-10T13:05:11Z  hop srv-sql01 -> dc01 as adm-dom01, type 10 remote interactive (4624 event 17115)
```

The static graph links all 120 hosts to the seed host. The temporal scope is the six hosts the
attacker could have reached and three captured accounts, plus `srv-app07`, which is reachable only
through a logon from an IP that had no DHCP lease (`causalhops why srv-app07` names the address).

## Design decisions

- **Strictly before, not at or before.** A hop needs the source compromised and the account
  captured at an earlier second. Same-second ties cannot be ordered by the log, so they do not
  count as proof. Events with the same timestamp are processed in event-id order. This can
  under-report by one hop when an attacker acts twice within one second.
- **Network logons do not expose credentials by default.** A type 3 logon leaves no reusable
  credential on the target, so the nightly backup service account does not become captured. This is
  an assumption, so it is a flag, and the tests run the scenario both ways.
- **Three values, not two.** An unresolvable source IP is neither proof nor exoneration. It yields
  `possible`, which propagates only as `possible`, so uncertainty does not silently widen the
  compromised set.
- **Earliest arrival in one sweep.** Time order makes a single O(E log E) pass exact. The cost is
  that remediation is a timeline event: a reimage or reset removes state from that moment, and
  findings made earlier are kept.
- **Verify with a different algorithm.** The oracle re-applies the rules over shuffled event order
  until nothing changes and shares no propagation code with the sweep. The validator re-checks
  chains from raw events. A bug would have to appear in all three the same way.
- **The synthetic baseline is quiet around the intrusion.** `causalhops.synth` removes baseline
  events that would touch the planted path after the intrusion starts (interactive logons on
  compromised servers, anything on `ws042` or by `u017` before the reimage), so the ground truth
  is exact. Exact agreement on this data therefore does not show robustness to realistic
  overlapping activity.
- **The static baseline is a measured comparison.** It runs on the same parsed events, so the
  over-scoping is a number rather than an argument.

## Testing

67 tests, run with `python -m pytest -q`:

- hand-built fixtures for every propagation rule (ordering, strictness, sessions, ties, remediation,
  the type 3 flag, possible status);
- parser tests for the event and lease formats, including lease boundaries and malformed input;
- acceptance tests on the seeded scenario: the temporal scope equals the planted ground truth,
  `srv-file02` is compromised by the day 9 hop and not the day 3 decoy, `svc-backup` is captured only
  with the type 3 flag, the post-reimage logon from `ws042` propagates only without remediation, and
  `10.20.1.57` resolves to `ws031` before the day 6 lease change and `ws077` after;
- 300 generated instances each for the sweep against the naive oracle (earliest times included),
  the relaxed pass against the oracle with unresolved sources, and the possible-versus-compromised
  invariant;
- every witness chain on the scenario passes the validator, and a forged chain is rejected;
- identical results under shuffled input order.

The oracle models the hop and capture rules without remediation, so reimage and reset behaviour is
covered by hand-built fixtures and the scenario tests, and the property tests compare the sweep
and the relaxed pass against the oracle, not the combined `scope()` with remediation.

## Project layout

```text
src/causalhops/
  ingest.py       event and DHCP parsing, lease resolution
  model.py        events, ordering, propagation rules, scope types
  sweep.py        time-ordered earliest-arrival sweep and three-valued scope
  remediation.py  reimage and reset timeline
  static.py       undirected BFS baseline
  validate.py     independent witness-chain validator
  oracle.py       naive fixpoint reference used by the tests
  synth.py        seeded environment, intrusion and ground truth
  report.py       text and JSON rendering
  cli.py          command line
tests/            fixtures, acceptance tests, oracle property tests
```

## License

MIT. See `LICENSE`.
