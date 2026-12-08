"""ADPosture — Active Directory account and policy hygiene, read with any domain user.

Password and lockout policy, krbtgt age, privileged group size and membership, accounts that need no password,
reversible encryption, DES-only, passwords in descriptions, readable password attributes, stale and never-expiring
accounts, the Guest account, end-of-life operating systems in computer objects and the AD Recycle Bin."""
from __future__ import annotations

import functools
import re
from datetime import datetime, timezone

from . import __version__
from . import _ad as ad
from . import _core as core
from . import _ldap as L

PW_WORDS = re.compile(r"(pass(word|wd|wort)?|pwd|pw\s*[:=]|kennwort|parola|şifre|sifre|contraseña|mot de passe|senha|\bpw\b|credential)", re.I)
EOL_OS = [(re.compile(r"Windows (2000|XP|Vista|7|8(?!\.1)|8\.1)\b", re.I), "client"),
          (re.compile(r"Server 2003|Server 2008|Server 2012", re.I), "server"),
          (re.compile(r"Windows 10 (?!Enterprise LTSC|.*2019|.*2021)", re.I), "client-10")]


class Ctx:
    def __init__(self, host: str, d: ad.Domain, args) -> None:
        self.host, self.d, self.args = host, d, args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []
        self.now = datetime.now(timezone.utc)

    def row(self, area: str, setting: str, value, verdict: str, accounts=None) -> None:
        self.rows.append({"host": self.host, "domain": self.d.dns, "area": area, "setting": setting, "value": value, "verdict": verdict,
                          "accounts": accounts or []})

    def find(self, check: str, title: str, sev: str, detail: str, remediation: str, evidence=None, accounts=None) -> None:
        ev = dict(evidence or {})
        if accounts is not None:
            ev["accounts"] = accounts[:200]
            ev["count"] = len(accounts)
        self.findings.append(core.Finding(self.host, 389, check, title, sev, detail, ev, remediation))


def _names(entries) -> list[str]:
    return sorted(e.get("sAMAccountName") for e in entries)


def password_policy(c, x: Ctx) -> None:
    o = x.d.obj
    minlen = o.int("minPwdLength")
    hist = o.int("pwdHistoryLength")
    maxage = L.interval(o.get("maxPwdAge"))
    lock = o.int("lockoutThreshold")
    lockdur = L.interval(o.get("lockoutDuration"))
    props = o.int("pwdProperties")
    complexity = bool(props & 1)
    reversible = bool(props & 16)
    x.row("password policy", "minimum length", minlen, "weak" if minlen < 12 else "ok")
    x.row("password policy", "complexity", "on" if complexity else "off", "ok" if complexity else "weak")
    x.row("password policy", "history", hist, "weak" if hist < 12 else "ok")
    x.row("password policy", "maximum age", "%d days" % maxage.days if maxage else "never expires", "info")
    x.row("password policy", "lockout threshold", lock or "none", "weak" if lock == 0 or lock > 10 else "ok")
    x.row("password policy", "lockout duration", ("%d min" % (lockdur.total_seconds() // 60)) if lockdur else "until admin unlocks", "info")
    x.row("password policy", "reversible encryption", "on" if reversible else "off", "weak" if reversible else "ok")
    if minlen < 12 or not complexity:
        sev = "high" if minlen < 8 or not complexity else "medium"
        x.find("ad-weak-password-policy", "Weak domain password policy (min length %d, complexity %s)" % (minlen, "on" if complexity else "off"),
               sev, "The default domain password policy allows short passwords (minimum %d characters%s). Password spraying with "
               "seasonal passwords such as Summer2026! will succeed against some accounts." % (minlen, "" if complexity else ", no complexity"),
               "Minimum 14 characters (12 with MFA), keep complexity or use a banned-password list (Entra Password Protection), "
               "and fine-grained policies of 20+ characters for admins and service accounts.",
               {"minPwdLength": minlen, "complexity": complexity, "pwdHistoryLength": hist})
    if lock == 0:
        x.find("ad-no-lockout", "No account lockout", "medium",
               "lockoutThreshold is 0: unlimited password guesses against every account, including online brute force.",
               "Set a lockout threshold (e.g. 10 attempts, 15 minutes) or rely on smart lockout at the identity provider.",
               {"lockoutThreshold": 0})
    if reversible:
        x.find("ad-reversible-policy", "Domain policy stores passwords with reversible encryption", "high",
               "pwdProperties has DOMAIN_PASSWORD_STORE_CLEARTEXT: passwords set from now on are stored decryptably in ntds.dit.",
               "Disable 'Store passwords using reversible encryption' and reset affected passwords.", {"pwdProperties": props})
    try:
        fg = c.search("CN=Password Settings Container,CN=System," + x.d.base, "(objectClass=msDS-PasswordSettings)",
                      ["name", "msDS-MinimumPasswordLength", "msDS-PSOAppliesTo", "msDS-LockoutThreshold"], L.ONELEVEL, 0)
        for p in fg:
            x.row("password policy", "fine-grained: " + p.get("name"), "min %s, lockout %s, applies to %d" %
                  (p.get("msDS-MinimumPasswordLength"), p.get("msDS-LockoutThreshold"), len(p.raw("msDS-PSOAppliesTo"))), "info")
    except L.LDAPError:
        pass


def krbtgt(c, x: Ctx) -> None:
    r = c.search(x.d.base, "(&(objectClass=user)(sAMAccountName=krbtgt))", ["pwdLastSet"], page_size=0)
    if not r:
        return
    days = ad.age_days(r[0].get("pwdLastSet"), x.now)
    x.row("kerberos", "krbtgt password age", "%s days" % days, "weak" if days and days > 180 else "ok")
    if days and days > 180:
        x.find("ad-krbtgt-old", "krbtgt password not changed for %d days" % days, "high" if days > 3 * 365 else "medium",
               "The krbtgt key signs every Kerberos ticket. A key that is years old means any golden ticket forged from a past "
               "compromise (or a backup of ntds.dit) is still valid.", "Reset the krbtgt password twice, at least 10 hours apart "
               "(New-KrbtgtKeys.ps1), and then every 180 days.", {"pwdLastSet_days": days})


def privileged(c, x: Ctx) -> None:
    groups = ad.privileged_members(c, x.d)
    da = {e.dn for g in ("Domain Admins", "Enterprise Admins", "Administrators") for e in groups.get(g, [])}
    tier0 = {}
    for g, mem in groups.items():
        en = [e for e in mem if ad.enabled(e)]
        x.row("privileged groups", g, len(en), "info", _names(en))
        if g in ad.TIER0:
            for e in en:
                tier0[e.dn] = e
        if g in ("Account Operators", "Server Operators", "Print Operators", "Backup Operators", "DnsAdmins") and en:
            x.find("ad-operator-groups-used", "Members in %s" % g, "medium",
                   "%s grants rights that lead to domain admin (logon to DCs, backup of ntds.dit, loading a DLL in the DNS "
                   "service). It should be empty: %s." % (g, ", ".join(_names(en))), "Empty the group and delegate specific rights instead.",
                   accounts=_names(en))
    if len(da) > 10:
        x.find("ad-too-many-admins", "%d accounts with domain admin rights" % len(da), "medium",
               "Domain Admins + Enterprise Admins + Administrators contain %d distinct accounts (recursively). Every one is a path to "
               "the whole domain." % len(da), "Reduce to a few named, tier-0 admin accounts.", accounts=sorted(tier0[k].get("sAMAccountName") for k in tier0))
    stale = [e for e in tier0.values() if (ad.age_days(e.get("lastLogonTimestamp"), x.now) or 9999) > 180]
    noexp = [e for e in tier0.values() if e.int("userAccountControl") & 0x10000]
    oldpw = [e for e in tier0.values() if (ad.age_days(e.get("pwdLastSet"), x.now) or 0) > 365]
    delegable = [e for e in tier0.values() if not e.int("userAccountControl") & 0x100000]
    x.row("privileged accounts", "password never expires", len(noexp), "weak" if noexp else "ok", _names(noexp))
    x.row("privileged accounts", "password older than 1 year", len(oldpw), "weak" if oldpw else "ok", _names(oldpw))
    x.row("privileged accounts", "inactive > 180 days", len(stale), "weak" if stale else "ok", _names(stale))
    if noexp or oldpw:
        acc = sorted(set(_names(noexp) + _names(oldpw)))
        x.find("ad-admin-old-passwords", "Privileged accounts with non-expiring or old passwords", "medium",
               "%d tier-0 account(s) have a password that never expires or is older than a year: %s." % (len(acc), ", ".join(acc)),
               "Rotate admin passwords, remove DONT_EXPIRE_PASSWORD from admin accounts, prefer smart-card / FIDO2 logon.", accounts=acc)
    if stale:
        x.find("ad-admin-stale", "Inactive privileged accounts", "medium",
               "%d privileged account(s) have not logged on for 180+ days and still hold their rights: %s." % (len(stale), ", ".join(_names(stale))),
               "Disable or remove unused admin accounts.", accounts=_names(stale))
    if delegable and x.d.level >= 3:
        x.find("ad-admin-delegable", "Privileged accounts can be delegated", "low",
               "%d tier-0 account(s) are neither 'sensitive and cannot be delegated' nor necessarily in Protected Users: their "
               "credentials can reach any server trusted for delegation." % len(delegable),
               "Set 'Account is sensitive and cannot be delegated' and add admins to Protected Users.", accounts=_names(delegable))


def accounts(c, x: Ctx) -> None:
    users = c.search(x.d.base, "(&(objectCategory=person)(objectClass=user))", ad.USER_ATTRS + ["userPassword", "unixUserPassword",
                                                                                              "unicodePwd", "msSFU30Password"])
    en = [u for u in users if ad.enabled(u)]
    x.row("accounts", "users (enabled / total)", "%d / %d" % (len(en), len(users)), "info")
    def flag(bit):
        return [u for u in en if u.int("userAccountControl") & bit]
    notreqd, reversible, des = flag(0x20), flag(0x80), flag(0x200000)
    noexpire = flag(0x10000)
    x.row("accounts", "password not required (PASSWD_NOTREQD)", len(notreqd), "weak" if notreqd else "ok", _names(notreqd))
    x.row("accounts", "reversible encryption", len(reversible), "weak" if reversible else "ok", _names(reversible))
    x.row("accounts", "DES-only Kerberos", len(des), "weak" if des else "ok", _names(des))
    x.row("accounts", "password never expires", len(noexpire), "info", _names(noexpire))
    if notreqd:
        x.find("ad-passwd-notreqd", "%d enabled account(s) do not require a password" % len(notreqd), "medium",
               "PASSWD_NOTREQD lets these accounts have an empty password regardless of policy: %s." % ", ".join(_names(notreqd)),
               "Clear the flag (Set-ADUser -PasswordNotRequired $false) and set a password.", accounts=_names(notreqd))
    if reversible:
        x.find("ad-reversible-accounts", "Accounts store their password with reversible encryption", "high",
               "ENCRYPTED_TEXT_PWD_ALLOWED: the clear-text password of %s can be recovered from ntds.dit / DCSync." % ", ".join(_names(reversible)),
               "Clear the flag and reset the passwords.", accounts=_names(reversible))
    if des:
        x.find("ad-des-only", "Accounts restricted to DES Kerberos encryption", "medium",
               "USE_DES_KEY_ONLY on %s: DES tickets are trivially brute-forced." % ", ".join(_names(des)),
               "Clear the flag; use AES.", accounts=_names(des))
    pw_desc = [u for u in users if PW_WORDS.search(u.get("description") + " " + u.get("info"))]
    if pw_desc:
        samples = {u.get("sAMAccountName"): (u.get("description") or u.get("info"))[:120] for u in pw_desc}
        if not x.args.show_secrets:
            samples = {k: re.sub(r"([:=]\s*|\s)(\S{2})\S+", r"\1\2***", v) for k, v in samples.items()}
        x.row("accounts", "password-like text in description / info", len(pw_desc), "weak", _names(pw_desc))
        x.find("ad-password-in-description", "Password-like text in user descriptions", "high",
               "Every domain user can read description and info. %d account(s) mention a password there: %s." % (len(pw_desc), "; ".join(
                   "%s: %s" % kv for kv in samples.items())), "Remove the text and reset those passwords.", {"samples": samples},
               accounts=_names(pw_desc))
    readable = [u for u in users if u.raw("userPassword") or u.raw("unixUserPassword") or u.raw("msSFU30Password") or u.raw("unicodePwd")]
    if readable:
        x.find("ad-readable-password-attribute", "Password attributes readable (userPassword / unixUserPassword)", "high",
               "These accounts have a value in a password attribute that the current user can read: %s." % ", ".join(_names(readable)),
               "Clear userPassword / unixUserPassword / msSFU30Password and reset the passwords.", accounts=_names(readable))
    stale = [u for u in en if (ad.age_days(u.get("lastLogonTimestamp"), x.now) or 0) > x.args.stale_days]
    never = [u for u in en if not L.filetime(u.get("lastLogonTimestamp")) and
             (ad.age_days(L.generalized_time(u.get("whenCreated")), x.now) or 0) > x.args.stale_days]
    x.row("accounts", "enabled, inactive > %d days" % x.args.stale_days, len(stale), "weak" if stale else "ok", _names(stale))
    x.row("accounts", "enabled, never logged on (older than %d days)" % x.args.stale_days, len(never), "weak" if never else "ok", _names(never))
    if len(stale) + len(never) > 0:
        x.find("ad-stale-accounts", "%d enabled user account(s) unused for %d+ days" % (len(stale) + len(never), x.args.stale_days), "low",
               "Unused enabled accounts keep their old passwords and are prime targets for password spraying.",
               "Disable accounts after 90 days of inactivity and delete them later.", accounts=_names(stale + never))
    guest = [u for u in users if u.get("sAMAccountName").lower() == "guest" or u.get("objectSid", "").endswith("-501")]
    for g in users:
        if L.sid_to_str(g.bytes("objectSid")).endswith("-501") and ad.enabled(g):
            x.find("ad-guest-enabled", "Domain Guest account enabled", "medium", "The built-in Guest account is enabled.", "Disable it.")
        if L.sid_to_str(g.bytes("objectSid")).endswith("-500"):
            age = ad.age_days(g.get("pwdLastSet"), x.now)
            x.row("accounts", "built-in Administrator password age", "%s days" % age, "weak" if age and age > 365 else "ok")
    del guest


def computers(c, x: Ctx) -> None:
    comps = c.search(x.d.base, "(objectCategory=computer)", ["name", "operatingSystem", "operatingSystemVersion", "lastLogonTimestamp",
                                                             "userAccountControl", "dNSHostName"])
    en = [e for e in comps if ad.enabled(e)]
    x.row("computers", "computers (enabled / total)", "%d / %d" % (len(en), len(comps)), "info")
    old = []
    for e in en:
        osn = e.get("operatingSystem")
        if any(rx.search(osn) for rx, _ in EOL_OS[:2]) and (ad.age_days(e.get("lastLogonTimestamp"), x.now) or 0) <= 90:
            old.append("%s (%s %s)" % (e.get("name"), osn, e.get("operatingSystemVersion")))
    x.row("computers", "active computers with an end-of-life OS", len(old), "weak" if old else "ok", old)
    if old:
        x.find("ad-eol-computers", "%d active computer(s) run an end-of-life Windows version" % len(old), "high",
               "Computer objects that logged on in the last 90 days report an operating system without security updates: %s."
               % ", ".join(old[:30]), "Upgrade or isolate them (see LegacyWindows for network confirmation).", accounts=old)
    stale = [e for e in en if (ad.age_days(e.get("lastLogonTimestamp"), x.now) or 0) > x.args.stale_days]
    x.row("computers", "enabled, inactive > %d days" % x.args.stale_days, len(stale), "info", [e.get("name") for e in stale])


def features(c, x: Ctx) -> None:
    try:
        r = c.search("CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services," + x.d.config,
                     "(objectClass=*)", ["msDS-EnabledFeatureBL"], L.BASE, 0)
        on = bool(r and r[0].raw("msDS-EnabledFeatureBL"))
    except L.LDAPError:
        on = False
    x.row("features", "AD Recycle Bin", "on" if on else "off", "ok" if on else "weak")
    if not on:
        x.find("ad-recycle-bin-off", "AD Recycle Bin not enabled", "low",
               "Deleted objects lose their attributes and group memberships; recovery after an incident or mistake needs an authoritative restore.",
               "Enable-ADOptionalFeature 'Recycle Bin Feature'.")


def audit(host: str, args) -> tuple[list, list] | None:
    try:
        c, d = ad.open_domain(host, args)
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
        core.debug("%s: %s" % (host, e))
        return None
    x = Ctx(host, d, args)
    try:
        for step in (password_policy, krbtgt, privileged, accounts, computers, features):
            try:
                step(c, x)
            except L.LDAPError as e:
                x.row(step.__name__, "error", str(e)[:100], "unknown")
    finally:
        c.close()
    return x.rows, x.findings


async def run(args) -> int:
    if not args.user:
        core.info("adposture: an account is needed (-u / -p or -H): AD hygiene is read over authenticated LDAP", False)
        return 2
    targets = core.build_targets(args, services=("ldap", "kerberos"), ports=(389, 88))
    hosts = list(dict.fromkeys(t.host for t in targets))[:1] if not args.all_dcs else list(dict.fromkeys(t.host for t in targets))
    report = core.Report("adposture", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), 4, args.rate, False, "dcs")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if not report.results:
        core.info("adposture: could not bind to LDAP on %s (wrong credentials, or not a DC?) — use --debug" % ", ".join(hosts), False)
        return 1
    for r in report.results:
        r["accounts_short"] = ", ".join(r["accounts"][:6]) + (" … +%d" % (len(r["accounts"]) - 6) if len(r["accounts"]) > 6 else "")
    if args.weak_only:
        report.results = [r for r in report.results if r["verdict"] == "weak"]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("area", "AREA"), ("setting", "SETTING"), ("value", "VALUE"), ("verdict", "VERDICT"), ("accounts_short", "ACCOUNTS")]


def parser():
    p = core.base_parser("adposture", "Active Directory hygiene with any domain user: password / lockout policy, krbtgt age, privileged "
                         "groups, PASSWD_NOTREQD, reversible encryption, passwords in descriptions, stale accounts, end-of-life OS "
                         "computers, Recycle Bin.", __version__,
                         epilog="examples:\n  adposture 10.0.0.10 -u alice -p 'Summer2026!' -d CORP\n"
                                "  adposture dc01.corp.local -u alice -H <NT hash> -d CORP --weak-only -o posture.md")
    ad.add_auth_args(p)
    g = p.add_argument_group("options")
    g.add_argument("--stale-days", type=int, default=90, help="inactivity threshold (default %(default)s)")
    g.add_argument("--weak-only", action="store_true", help="table shows only weak settings")
    g.add_argument("--show-secrets", action="store_true", help="show password-like description text unmasked")
    g.add_argument("--all-dcs", action="store_true", help="query every given DC (default: the first that answers is enough)")
    p.set_defaults(timeout=15.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
