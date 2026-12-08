import argparse
from datetime import datetime, timedelta, timezone

from fake_ldap import FakeDirectory, FakeEntry, sid_bytes

from adposture import _ad as ad
from adposture import cli

BASE = "DC=corp,DC=local"
DOM = "S-1-5-21-1-2-3"


def ft(days_ago: int) -> str:
    t = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return str(int((t - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000))


def user(name, uac=0x200, last=5, pwd=5, desc="", groups=(), sid_rid=None, **kw):
    return FakeEntry("CN=%s,CN=Users,%s" % (name, BASE), objectClass=["top", "person", "user"], sAMAccountName=name,
                     userAccountControl=uac, lastLogonTimestamp=ft(last), pwdLastSet=ft(pwd), description=desc,
                     memberOf=list(groups), whenCreated="20200101000000.0Z",
                     objectSid=sid_bytes("%s-%d" % (DOM, sid_rid or (1000 + hash(name) % 5000))), **kw)


def group(name, sid):
    return FakeEntry("CN=%s,CN=Users,%s" % (name, BASE), objectClass=["top", "group"], sAMAccountName=name, objectSid=sid_bytes(sid))


def directory(policy=None):
    da = "CN=Domain Admins,CN=Users,%s" % BASE
    pol = dict(minPwdLength=7, pwdHistoryLength=24, maxPwdAge="-36288000000000", lockoutThreshold=0, lockoutDuration="-18000000000",
               pwdProperties=0)
    pol.update(policy or {})
    return FakeDirectory([
        FakeEntry(BASE, objectClass=["domain"], objectSid=sid_bytes(DOM), **pol),
        group("Domain Admins", DOM + "-512"),
        user("Administrator", sid_rid=500, groups=[da]),
        user("old_admin", uac=0x10200, last=400, pwd=900, groups=[da]),
        user("krbtgt", uac=0x202, pwd=1200, sid_rid=502),
        user("helpdesk", desc="temp password Welcome1"),
        user("nopass", uac=0x220),
        user("legacy_app", uac=0x280),
        user("idle", last=200),
        FakeEntry("CN=WS01,CN=Computers," + BASE, objectClass=["computer"], name="WS01", operatingSystem="Windows 7 Professional",
                  operatingSystemVersion="6.1 (7601)", lastLogonTimestamp=ft(3), userAccountControl=0x1000),
        FakeEntry("CN=WS02,CN=Computers," + BASE, objectClass=["computer"], name="WS02", operatingSystem="Windows 11 Enterprise",
                  lastLogonTimestamp=ft(3), userAccountControl=0x1000),
    ])


def run_audit(dirx, monkeypatch=None, **kw):
    args = argparse.Namespace(stale_days=90, show_secrets=False, timeout=5, user="u", password="p", domain="CORP", hashes=None,
                              ldaps=False, ldap_port=0)
    args.__dict__.update(kw)
    import pytest
    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(cli.L, "connect", lambda *a, **k: dirx)
        rows, findings = cli.audit("10.0.0.10", args)
    finally:
        mp.undo()
    return argparse.Namespace(rows=rows, findings=findings)


def test_findings_on_weak_domain():
    x = run_audit(directory())
    sev = {f.check: f.severity for f in x.findings}
    assert sev["ad-weak-password-policy"] == "high"  # min 7, no complexity
    assert sev["ad-no-lockout"] == "medium"
    assert sev["ad-krbtgt-old"] == "high"  # > 3 years
    assert sev["ad-passwd-notreqd"] == "medium"
    assert sev["ad-reversible-accounts"] == "high"
    assert sev["ad-password-in-description"] == "high"
    assert sev["ad-admin-old-passwords"] == "medium"
    assert sev["ad-eol-computers"] == "high"
    assert sev["ad-stale-accounts"] == "low"
    assert sev["ad-recycle-bin-off"] == "low"


def test_description_is_masked_unless_asked():
    f = next(f for f in run_audit(directory()).findings if f.check == "ad-password-in-description")
    assert "Welcome1" not in f.detail
    f = next(f for f in run_audit(directory(), show_secrets=True).findings if f.check == "ad-password-in-description")
    assert "Welcome1" in f.detail


def test_strong_policy_has_no_policy_findings():
    x = run_audit(directory({"minPwdLength": 14, "pwdProperties": 1, "lockoutThreshold": 10}))
    assert not {"ad-weak-password-policy", "ad-no-lockout", "ad-reversible-policy"} & {f.check for f in x.findings}


def test_privileged_members_recursive():
    dirx = directory()
    d = ad.Domain("h", BASE, "corp.local", sid=DOM)
    names = sorted(e.get("sAMAccountName") for e in ad.privileged_members(dirx, d, ["Domain Admins"])["Domain Admins"])
    assert names == ["Administrator", "old_admin"]


def test_eol_regex():
    assert any(rx.search("Windows Server 2012 R2 Standard") for rx, _ in cli.EOL_OS[:2])
    assert not any(rx.search("Windows Server 2022 Standard") for rx, _ in cli.EOL_OS[:2])
    assert any(rx.search("Windows XP Professional") for rx, _ in cli.EOL_OS[:2])


def test_requires_account(capsys):
    assert cli.main(["10.0.0.10"]) == 2
