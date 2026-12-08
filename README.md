# ADPosture

[![CI](https://github.com/BegdeBekir/ADPosture/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/ADPosture/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Active Directory hygiene with any domain user: password and lockout policy, krbtgt age, privileged groups, PASSWD_NOTREQD, reversible encryption, passwords in descriptions, stale accounts and end-of-life computers.**

Every internal pentest report has an "Active Directory hygiene" section, and every domain user can read the data
behind it. ADPosture reads it over LDAP in one pass and turns it into findings with the accounts named: the default
password and lockout policy (and fine-grained policies), the age of the krbtgt key, who is in the privileged groups
(recursively) and how those accounts are configured, accounts that need no password or keep a reversible one,
DES-only accounts, password-like text in descriptions, password attributes readable by everyone, stale and
never-used accounts, the Guest account, computer objects with an end-of-life Windows and whether the AD Recycle Bin
is on.

It ships its own LDAP client (NTLM with signing and sealing, pass-the-hash, LDAPS) and needs no third-party package.

Step **10** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `ad-weak-password-policy` | high/medium | Minimum length under 12 or complexity off |
| `ad-no-lockout` | medium | lockoutThreshold 0: unlimited guesses |
| `ad-reversible-policy / ad-reversible-accounts` | high | Passwords stored with reversible encryption |
| `ad-krbtgt-old` | high/medium | krbtgt password older than 180 days (high after 3 years) |
| `ad-operator-groups-used` | medium | Members in Account / Server / Print / Backup Operators or DnsAdmins |
| `ad-too-many-admins` | medium | More than 10 accounts with domain admin rights |
| `ad-admin-old-passwords / ad-admin-stale / ad-admin-delegable` | medium/low | Tier-0 accounts with old or non-expiring passwords, inactive, or delegable |
| `ad-passwd-notreqd` | medium | Enabled accounts with PASSWD_NOTREQD |
| `ad-des-only` | medium | Accounts restricted to DES |
| `ad-password-in-description` | high | Password-like text in description / info (masked by default) |
| `ad-readable-password-attribute` | high | userPassword / unixUserPassword / msSFU30Password readable |
| `ad-stale-accounts` | low | Enabled users unused for 90+ days |
| `ad-guest-enabled` | medium | Domain Guest account enabled |
| `ad-eol-computers` | high | Active computer objects with an end-of-life Windows |
| `ad-recycle-bin-off` | low | AD Recycle Bin not enabled |

## How it works

One authenticated LDAP session (NTLM sealed on 389, or LDAPS) and a handful of paged searches: the domain object
(policy attributes), the Password Settings Container, krbtgt, the privileged groups by well-known SID with recursive
membership (LDAP_MATCHING_RULE_IN_CHAIN, with a manual fallback), all users and computers with a small attribute set,
and the Recycle Bin optional feature. The first DC that answers is enough; `--all-dcs` queries all of them.

The table lists every setting with a verdict (ok / weak / info) and the accounts behind it; JSON keeps the full
account lists for the report appendix.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/ADPosture
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/ADPosture/releases/latest) and `pip install` it. Without installing: `python -m adposture …` from a checkout.

## Usage

```bash
# with a domain user
adposture 10.0.0.10 -u alice -p 'Summer2026!' -d CORP

# pass-the-hash, only weak settings, report files
adposture 10.0.0.10 -u alice -H 8846f7eaee8fb117ad06bdd830b7586c -d CORP --weak-only -o ad.json -o ad.md

# DCs from HostSweep
adposture --from hosts.json -u alice -p 'Summer2026!' -d CORP
```

Example output (from the [test lab](#tested-against)):

```text
SEVERITY  TARGET          FINDING
--------  --------------  -----------------------------------------------------
HIGH      10.77.0.10:389  Weak domain password policy (min length 5, complexity off)
HIGH      10.77.0.10:389  Password-like text in user descriptions
MEDIUM    10.77.0.10:389  No account lockout
MEDIUM    10.77.0.10:389  1 enabled account(s) do not require a password
MEDIUM    10.77.0.10:389  Privileged accounts with non-expiring or old passwords
MEDIUM    10.77.0.10:389  Inactive privileged accounts
LOW       10.77.0.10:389  Privileged accounts can be delegated
LOW       10.77.0.10:389  AD Recycle Bin not enabled
```

### Tool options

| Option | Meaning |
|---|---|
| `-u / -p / -d / -H` | domain account (required): any user works |
| `--stale-days N` | inactivity threshold, default 90 |
| `--weak-only` | table shows only weak settings |
| `--show-secrets` | print password-like description text unmasked |
| `--all-dcs` | query every given DC instead of the first that answers |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
hostsweep 10.0.0.0/24 -o hosts.json
adposture --from hosts.json -u alice -p 'Summer2026!' -d CORP -o ad.json
kerberosaudit --from hosts.json -u alice -p 'Summer2026!' -d CORP
```

## Safety

Reads only, over one authenticated LDAP session. No writes, no password guessing; description text that looks like a password is masked unless --show-secrets is given.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Tested against the lab Samba AD DC with a weak policy, PASSWD_NOTREQD and description-password accounts and a stale admin seeded; all were reported.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | **ADPosture** | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |

## License

MIT — see [LICENSE](LICENSE).
