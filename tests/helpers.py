"""Small builders for hand-made events."""

from __future__ import annotations

from causalhops.model import Event


def logon(eid, t, host, account, ltype=3, source=None, lid=None, ip=None):
    if ltype == 2:
        source = host
    return Event(eid, 4624, t, host, account, ltype, lid, source, ip)


def explicit(eid, t, host, account):
    return Event(eid, 4648, t, host, account)


def logoff(eid, t, host, account, lid):
    return Event(eid, 4634, t, host, account, logon_id=lid)
