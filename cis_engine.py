#!/usr/bin/env python3
"""CIS FortiGate 7.0.x audit engine: parses a config backup and returns findings with evidence.

Usage: python3 cis_engine.py CONFIG [RESULTS_FILE] [--out-dir DIR] [--redact-network]
"""
import argparse
import os
import re
import sys
from datetime import datetime

VERSION = "2.0"

SECRET_KEY = re.compile(
    r"passw|passwd|secret|psk|private-key|passphrase|auth-pwd|priv-pwd|token$|^key$|-key$|^certificate$",
    re.I)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


# ---------------------------------------------------------------- parser
class Node:
    def __init__(self, kind, name, start):
        self.kind, self.name, self.start = kind, name, start
        self.end = start
        self.children = []
        self.settings = {}  # key -> (values, first_line, last_line)

    def get(self, key):
        item = self.settings.get(key)
        return item[0] if item else []

    def value(self, key):
        return " ".join(self.get(key))

    def line(self, key):
        item = self.settings.get(key)
        return item[1] if item else None

    def walk(self):
        yield self
        for child in self.children:
            yield from child.walk()

    def edits(self):
        return [c for c in self.children if c.kind == "edit"]


def tokenize(text):
    """Split a statement into tokens. Returns (tokens, unterminated_quote)."""
    tokens, current, quoted, have, i = [], "", False, False, 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            current += text[i + 1]
            have = True
            i += 2
            continue
        if c == '"':
            quoted, have = not quoted, True
        elif c.isspace() and not quoted:
            if have:
                tokens.append(current)
            current, have = "", False
        else:
            current += c
            have = True
        i += 1
    if have:
        tokens.append(current)
    return tokens, quoted


class Config:
    def __init__(self, text, redact_network=False):
        self.lines = text.replace("\r", "").split("\n")
        self.shown = list(self.lines)  # what may appear in a report
        self.redact_network = redact_network
        self.root = Node("config", "", 0)
        self._parse()
        if redact_network:
            self.shown = [IPV4.sub("x.x.x.x", s) for s in self.shown]

    def _parse(self):
        stack, i, total = [self.root], 0, len(self.lines)
        while i < total:
            first = i
            statement = self.lines[i].strip()
            tokens, open_quote = tokenize(statement)
            while open_quote and i + 1 < total:  # multi-line quoted value
                i += 1
                statement += "\n" + self.lines[i]
                tokens, open_quote = tokenize(statement)
            last = i
            i += 1
            if not tokens or statement.startswith("#"):
                continue
            word, node = tokens[0].lower(), stack[-1]
            if word in ("config", "edit"):
                name = " ".join(tokens[1:])
                child = Node(word, name.lower() if word == "config" else name, first + 1)
                node.children.append(child)
                stack.append(child)
            elif word in ("end", "next"):
                want = "config" if word == "end" else "edit"
                while len(stack) > 1:
                    closed = stack.pop()
                    closed.end = first + 1
                    if closed.kind == want:
                        break
            elif word == "set" and len(tokens) > 1:
                key = tokens[1].lower()
                node.settings[key] = (tokens[2:], first + 1, last + 1)
                self._redact(node, stack, key, tokens[2:], first, last)
        for node in stack[1:]:
            node.end = total

    def _redact(self, node, stack, key, values, first, last):
        community = key == "name" and any(n.name == "system snmp community" for n in stack)
        if not (community or SECRET_KEY.search(key) or (values and values[0] == "ENC")):
            return
        if key in ("expire-password", "password-expire", "reuse-password", "password-policy"):
            return
        indent = self.lines[first][:len(self.lines[first]) - len(self.lines[first].lstrip())]
        self.shown[first] = f"{indent}set {key} <redacted>"
        for n in range(first + 1, last + 1):
            self.shown[n] = f"{indent}<redacted>"

    def blocks(self, name):
        return [n for n in self.root.walk() if n.kind == "config" and n.name == name]


# ---------------------------------------------------------------- evidence
class Evidence:
    def __init__(self, cfg):
        self.cfg = cfg
        self.notes = []
        self.lines = {}  # line number -> highlighted?

    def note(self, text):
        if self.cfg.redact_network:
            text = IPV4.sub("x.x.x.x", text)
        self.notes.append(text)

    def mark(self, number, hit=False):
        if number:
            self.lines[number] = self.lines.get(number, False) or hit

    def header(self, node):
        self.mark(node.start)
        self.mark(node.end)

    def setting(self, node, key, hit=True):
        item = node.settings.get(key)
        if item:
            self.header(node)
            for n in range(item[1], item[2] + 1):
                self.mark(n, hit)

    def rows(self, limit=60):
        numbers = sorted(self.lines)
        rows = [(n, self.cfg.shown[n - 1], self.lines[n]) for n in numbers[:limit]]
        if len(numbers) > limit:
            self.note(f"{len(numbers) - limit} further evidence lines omitted.")
        return rows


class Ctx:
    """Lookups that record what they looked at as evidence."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.ev = Evidence(cfg)

    def blocks(self, name, report_missing=True):
        found = self.cfg.blocks(name)
        if not found and report_missing:
            self.ev.note(f"Block 'config {name}' is not in the file.")
        return found

    def setting(self, name, key):
        """Return the values of `set key` in block `name`, or [] when not present."""
        blocks = self.blocks(name)
        for block in blocks:
            if key in block.settings:
                self.ev.setting(block, key)
                return block.get(key)
        if blocks:
            self.ev.header(blocks[0])
            self.ev.note(f"'set {key}' is not present in 'config {name}'. Backups usually omit "
                         "default values; confirm with 'show full-configuration'.")
        return []

    def is_set(self, name, key, expected):
        return " ".join(self.setting(name, key)).lower() == expected

    def entries(self, name):
        return [e for b in self.cfg.blocks(name) for e in b.edits()]

    def policies(self):
        return [p for p in self.entries("firewall policy") if p.value("status") != "disable"]

    def accept_policies(self):
        return [p for p in self.policies() if p.value("action") == "accept"]


# ---------------------------------------------------------------- controls
CONTROLS = []


def control(fid, title, risk, domain, impact):
    def register(fn):
        CONTROLS.append(dict(id=fid, title=title, risk=risk, domain=domain, impact=impact, fn=fn))
        return fn
    return register


def result(status, fix, description, remediation):
    return status, fix, description, remediation


def verdict(ok, passed, failed, bad="Fail"):
    """passed/failed are (fix, description, remediation)."""
    return result("Pass", *passed) if ok else result(bad, *failed)


# ---------- Network & system
D1 = "Network & System"


@control("FG-1.1", "Ensure DNS server is configured", "Medium", D1,
         "Name resolution failures can disrupt FortiGuard updates, NTP and Fabric services.")
def c_dns(c):
    p, s = c.setting("system dns", "primary"), c.setting("system dns", "secondary")
    return verdict(p and s,
                   ("Planned", "Both primary and secondary trusted DNS servers must be set to ensure resilient name resolution across control-plane lookups and Security Fabric dependencies.",
                    "CLI: config system dns → set primary <ip> → set secondary <ip> → end."),
                   ("Quick", "Missing or incomplete DNS settings reduce resilience and may break FortiGuard lookups, NTP hostname resolution, and Fabric services.",
                    "Set both DNS servers under System › DNS or CLI; prefer in-DC resolvers with upstream recursion restrictions."))


@control("FG-1.2", "Block intra-zone traffic by default", "High", D1,
         "Lateral movement between interfaces of the same zone goes uncontrolled.")
def c_zone(c):
    zones = c.entries("system zone")
    fix = "When zones exist: config system zone → edit <zone> → set intrazone deny → end."
    if not zones:
        c.ev.note("No zones are defined.")
        return result("Manual", "Quick", "If administrative zones are used, default intra-zone traffic should be denied to prevent lateral movement; explicit allows are created for necessary flows.", fix)
    open_zones = [z for z in zones if z.value("intrazone") == "allow"]
    for z in zones:
        c.ev.header(z)
        c.ev.setting(z, "intrazone", hit=z in open_zones)
    c.ev.note(f"{len(open_zones)} of {len(zones)} zones allow intra-zone traffic (the FortiOS default is deny).")
    return verdict(not open_zones,
                   ("Planned", "Intra-zone default is deny; reduces implicit east-west movement within logical groups.",
                    "Keep deny-by-default and permit per-application through explicit policies."),
                   ("Quick", "At least one zone allows all intra-zone traffic; this undermines segmentation intent and complicates monitoring.",
                    "Set intrazone deny on each zone; add explicit zone-internal policies only where justified."))


def wan_interfaces(c):
    default_devices = {r.value("device") for r in c.entries("router static")
                       if r.value("dst") in ("", "0.0.0.0 0.0.0.0", "0.0.0.0/0") and r.value("dstaddr") == ""}
    return [i for i in c.entries("system interface")
            if re.match(r"wan\d*$", i.name, re.I) or i.value("role").lower() == "wan" or i.name in default_devices]


def interfaces_with(c, interfaces, protocols):
    bad = []
    for i in interfaces:
        found = sorted(set(protocols) & {v.lower() for v in i.get("allowaccess")})
        if found:
            bad.append(i)
            c.ev.header(i)
            c.ev.setting(i, "allowaccess")
            c.ev.note(f"Interface '{i.name}' allows: {', '.join(found)}.")
    return bad


@control("FG-1.3", "Disable management services on WAN", "Critical", D1,
         "Internet-exposed management services invite credential theft, brute force and device takeover.")
def c_wan_mgmt(c):
    wans = wan_interfaces(c)
    if not wans:
        c.ev.note("No WAN interface could be identified (wan* name, role wan, or default-route device).")
        return result("Manual", "Quick", "Unnecessary management services on external interfaces enlarge the attack surface and expose device plane to internet scanning.",
                      "Identify WAN interfaces and ensure allowaccess excludes http, telnet, snmp, radius-acct (and consider restricting https/ssh via trusted hosts/VPN).")
    c.ev.note("WAN interfaces checked: " + ", ".join(w.name for w in wans) + ".")
    bad = interfaces_with(c, wans, ("http", "telnet", "snmp", "radius-acct"))
    if not bad:
        for w in wans:
            c.ev.header(w)
            c.ev.setting(w, "allowaccess", hit=False)
    return verdict(not bad,
                   ("Planned", "External interfaces have no insecure management services exposed; continue to enforce trusted hosts and VPN-only management.",
                    "Keep mgmt surface internal/VPN; verify no http/telnet/snmp/radius-acct on WAN."),
                   ("Quick", "At least one external interface exposes a management service (http/telnet/snmp/radius-acct). This is a high-risk internet-facing plane exposure.",
                    "On each WAN port: unset insecure allowaccess; prefer mgmt via inside jump/VPN; enforce trusted hosts and MFA."))


def global_enable(fid, title, risk, domain, impact, key, want, fix_pass, fix_fail, d_pass, d_fail, r_pass, r_fail, bad="Fail", block="system global"):
    """Register a control that passes when `set <key> <want>` is present."""
    @control(fid, title, risk, domain, impact)
    def check(c):
        return verdict(c.is_set(block, key, want), (fix_pass, d_pass, r_pass), (fix_fail, d_fail, r_fail), bad)
    return check


global_enable("FG-2.1.1", "Enable Pre-Login Banner", "Low", D1,
              "Weaker legal standing against unauthorised access.",
              "pre-login-banner", "enable", "Planned", "Quick",
              "A legal banner presented before authentication establishes acceptable-use terms and supports prosecution/disciplinary readiness.",
              "Without a pre-auth banner, legal terms may not be enforceable and user expectations around monitoring may be unclear.",
              "Configure banner text under Replacement Messages › Pre-login Disclaimer.",
              "config system global → set pre-login-banner enable; customize text in Replacement Messages.")
global_enable("FG-2.1.2", "Enable Post-Login Banner", "Low", D1,
              "Administrators may be unaware of their monitoring and usage obligations.",
              "post-login-banner", "enable", "Planned", "Quick",
              "A post-auth banner reinforces acceptable-use and can include sensitivity notices or SOC contact.",
              "Adding a post-login banner helps reinforce responsibilities for authenticated admins and operators.",
              "Maintain clear post-login language with contacts for incident reporting.",
              "config system global → set post-login-banner enable; set message under Replacement Messages.")


@control("FG-2.1.3", "Timezone configured", "Medium", D1,
         "Misaligned timestamps slow incident investigation.")
def c_timezone(c):
    return verdict(c.setting("system global", "timezone"),
                   ("Planned", "Correct timezone ensures time-aligned logs, certificates, and automation; prevents SIEM confusion.",
                    "Validate the timezone matches the site standard."),
                   ("Quick", "Unspecified timezone can skew log correlation and SOAR playbooks.",
                    "config system global → set timezone <ID> (see 'set timezone ?')."), "Manual")


@control("FG-2.1.4", "NTP enabled with servers", "High", D1,
         "Clock drift breaks authentication, certificate validation and log correlation.")
def c_ntp(c):
    enabled = c.is_set("system ntp", "ntpsync", "enable")
    servers = [e for n in c.cfg.blocks("system ntp") for sub in n.children
               if sub.name == "ntpserver" for e in sub.edits()]
    for e in servers:
        c.ev.header(e)
        c.ev.setting(e, "server")
    fortiguard = any(n.value("type") != "custom" for n in c.cfg.blocks("system ntp"))
    c.ev.note(f"{len(servers)} custom NTP server(s) listed." + (" FortiGuard time source is in use." if fortiguard and not servers else ""))
    return verdict(enabled and bool(servers),
                   ("Planned", "Reliable time sync is critical for TLS validation, log parity, and HA failover accuracy.",
                    "Keep ≥2 NTP sources (prefer in-DC or authenticated); monitor drift."),
                   ("Quick", "Absent or disabled NTP causes drift that breaks auth and complicates investigations.",
                    "config system ntp → set ntpsync enable; config ntpserver add at least two stratum-trusted sources."))


@control("FG-2.1.5", "Hostname set", "Low", D1, "Devices are hard to tell apart in logs and inventories.")
def c_hostname(c):
    return verdict(c.setting("system global", "hostname"),
                   ("Planned", "Unique hostname enables asset inventory, FAZ correlation, and change management traceability.",
                    "Standardize to site-role-index (e.g., BRN-FGT-01)."),
                   ("Quick", "Default or missing hostname complicates monitoring and RCA.",
                    "config system global → set hostname <unique>."))


@control("FG-2.1.6", "Latest firmware installed", "Critical", D1,
         "Known, actively exploited FortiOS vulnerabilities may be present.")
def c_firmware(c):
    for number, line in enumerate(c.cfg.lines[:5], 1):
        if line.startswith("#config-version="):
            c.ev.mark(number, True)
            c.ev.note("Model and firmware version come from the backup header; compare them with current advisories.")
    return result("Manual", "Involved", "Running current FortiOS (following the recommended upgrade path) closes PSIRT vulnerabilities and improves stability.",
                  "Compare 'get system status' with FortiGuard PSIRT and the Fortinet upgrade tool; plan hop-by-hop upgrade windows.")


@control("FG-2.1.7", "Disable USB Auto-Install", "Medium", D1,
         "Anyone with physical access can load configuration or firmware from USB.")
def c_usb(c):
    a = c.is_set("system auto-install", "auto-install-config", "disable")
    b = c.is_set("system auto-install", "auto-install-image", "disable")
    return verdict(a and b,
                   ("Planned", "Prevents rogue/accidental configuration or firmware loads via removable media.",
                    "Keep both auto-install toggles disabled."),
                   ("Quick", "Unattended auto-install increases risk of malicious reconfiguration.",
                    "config system auto-install → set auto-install-config disable; set auto-install-image disable → end."))


global_enable("FG-2.1.8", "Disable TLS static-key ciphers", "High", D1,
              "Captured sessions can be decrypted later if the key is compromised.",
              "ssl-static-key-ciphers", "disable", "Planned", "Quick",
              "Avoids obsolete TLS ciphersuites that allow no forward secrecy or weak key reuse.",
              "Static-key TLS enables some attacks; modern suites (ECDHE) should be enforced.",
              "Keep ssl-static-key-ciphers disable.",
              "config system global → set ssl-static-key-ciphers disable.")
global_enable("FG-2.1.9", "Enable global strong crypto", "High", D1,
              "Attackers may force weak ciphers and intercept management traffic.",
              "strong-crypto", "enable", "Planned", "Quick",
              "Forces modern ciphers and protocol floors; reduces downgrade exposure.",
              "Weaker crypto may be negotiated without this global guardrail.",
              "Retain strong-crypto enable.", "config system global → set strong-crypto enable.")
global_enable("FG-2.1.10", "GUI uses secure TLS version", "High", D1,
              "Legacy handshakes expose administrator sessions.",
              "admin-https-ssl-versions", "tlsv1-3", "Planned", "Quick",
              "Restricts GUI HTTPS to TLS 1.3, eliminating legacy handshakes.",
              "Broader TLS versions risk weaker suites and unexpected client behavior.",
              "Audit ciphers from a management jump host using nmap/sslscan.",
              "config system global → set admin-https-ssl-versions tlsv1-3.")
global_enable("FG-2.1.11", "CDN enabled for GUI", "Low", D1, "Slower GUI over distant links; no security impact.",
              "gui-cdn-usage", "enable", "Planned", "Planned",
              "Improves GUI responsiveness over high-latency links; optional for security posture.",
              "Not a security risk; performance optimization only.",
              "No action; optional performance feature.",
              "Enable if operators manage devices over distant networks.", bad="Manual")
global_enable("FG-2.1.12", "Log single-CPU overload events", "Medium", D1,
              "Performance incidents may be missed or misdiagnosed.",
              "log-single-cpu-high", "enable", "Planned", "Quick",
              "Per-core saturation can be masked by overall CPU averages; logging aids RCA.",
              "Without this, hidden dataplane hotspots are harder to find.",
              "Retain for capacity planning.",
              "config system global → set log-single-cpu-high enable.", bad="Manual")

# ---------- Authentication & admin
D2 = "Authentication & Admin"

global_enable("FG-2.2.1", "Password policy enabled", "High", D2,
              "Weak or reused administrator passwords can be guessed.",
              "status", "enable", "Planned", "Involved",
              "Centralized password complexity/length/expiry reduces weak admin credentials.",
              "Without enforced complexity, admins may reuse weak secrets across devices.",
              "Review min length ≥12, mix of classes, history ≥10, expiry ≤90d.",
              "config system password-policy → set status enable; configure length/classes/history/expiry.",
              block="system password-policy")


@control("FG-2.2.2", "Admin retry lockout set", "High", D2, "Online password guessing is not slowed down.")
def c_lockout(c):
    t = c.setting("system global", "admin-lockout-threshold")
    d = c.setting("system global", "admin-lockout-duration")
    return verdict(t and d,
                   ("Planned", "Throttles brute-force attempts against admin services.", "Threshold ~3; duration ~900s are sensible defaults."),
                   ("Quick", "Unlimited or default retry settings make online password spraying easier.",
                    "config system global → set admin-lockout-threshold 3 → set admin-lockout-duration 900."))


@control("FG-2.3.1", "SNMPv3 only", "High", D2, "SNMP community strings can be sniffed, exposing device data.")
def c_snmp(c):
    communities = c.entries("system snmp community")
    users = c.entries("system snmp user")
    for e in communities:
        c.ev.header(e)
        c.ev.setting(e, "name")
    for e in users:
        c.ev.header(e)
    c.ev.note(f"{len(communities)} v1/v2c community(ies) and {len(users)} v3 user(s) defined.")
    passed = ("Planned", "Disables insecure v1/v2c and uses v3 auth-priv to protect credentials and telemetry.", "Maintain v3 with SHA-2/AES; rotate keys periodically.")
    failed = ("Quick", "Presence of communities (v1/v2c) enables sniffing and spoofing of management traffic.", "Delete communities; create SNMPv3 users with auth-priv; restrict hosts.")
    if communities:
        return result("Fail", *failed)
    if users:
        return result("Pass", *passed)
    return result("Manual", "Quick", "SNMP does not appear to be configured; confirm monitoring is not expected on this device.",
                  "If SNMP is needed, configure SNMPv3 users only.")


@control("FG-2.3.2", "SNMP trusted hosts restricted", "Medium", D2, "Any reachable source can probe the SNMP service.")
def c_snmp_hosts(c):
    users = c.entries("system snmp user")
    if not users:
        c.ev.note("No SNMPv3 users are defined.")
    missing = []
    for u in users:
        hosts = u.get("hosts") or u.get("query-hosts") or u.get("notify-hosts")
        c.ev.header(u)
        for key in ("hosts", "query-hosts", "notify-hosts"):
            c.ev.setting(u, key)
        if not hosts or "0.0.0.0" in hosts:
            missing.append(u.name)
    if missing:
        c.ev.note("No restricted host list for user(s): " + ", ".join(missing) + ".")
    return verdict(users and not missing,
                   ("Planned", "Limiting SNMP to exact mgmt subnets narrows probing surface.", "Keep exact host lists; avoid 0.0.0.0/0."),
                   ("Quick", "Open SNMP access lets any source attempt v3 auth or cause noise/DoS.", "For each v3 user: set hosts <IPlist>."), "Manual")


def admins(c):
    return c.entries("system admin")


@control("FG-2.4.1", "Default 'admin' password changed", "Critical", D2,
         "Default or shared credentials give full control of the firewall.")
def c_admin_pw(c):
    for a in admins(c):
        if a.name == "admin":
            c.ev.header(a)
            c.ev.setting(a, "password")
            c.ev.note("The 'admin' account exists. A backup cannot show whether its password is the default.")
    return result("Manual", "Quick", "Factory credentials must be replaced; best practice is to disable 'admin' and use named accounts with RBAC.",
                  "Verify via 'config system admin'; rotate to per-admin accounts + MFA (TOTP/SAML).")


@control("FG-2.4.2", "Admin trusted hosts", "High", D2,
         "Administrator login is reachable from untrusted networks.")
def c_trusthost(c):
    entries = admins(c)
    missing, wide = [], []
    for a in entries:
        keys = [k for k in a.settings if re.match(r"(ip6-)?trusthost\d+$", k)]
        c.ev.header(a)
        if not keys:
            missing.append(a.name)
            c.ev.mark(a.start, True)
        for k in keys:
            values = a.get(k)
            is_wide = bool(values) and values[0] in ("0.0.0.0", "0.0.0.0/0", "::/0")
            c.ev.setting(a, k, hit=is_wide)
            if is_wide:
                wide.append(a.name)
    if not entries:
        c.ev.note("No administrator accounts found in the file.")
    if missing:
        c.ev.note("No trusted host for: " + ", ".join(missing) + ".")
    if wide:
        c.ev.note("Any-source trusted host for: " + ", ".join(sorted(set(wide))) + ".")
    return verdict(entries and not missing and not wide,
                   ("Planned", "Admin access limited to known source ranges; reduces password-spray and scanning risk.", "Keep exact ranges; review on topology changes."),
                   ("Quick", "Without trusted hosts on every administrator, the management plane is reachable from any source permitted by interface allowaccess.",
                    "config system admin → edit <user> → set trusthost1 <ip> <mask>."))


@control("FG-2.4.3", "Admin profiles least privilege", "High", D2, "A single compromised account can change everything.")
def c_profiles(c):
    for a in admins(c):
        c.ev.header(a)
        c.ev.setting(a, "accprofile", hit=a.value("accprofile") == "super_admin")
    supers = [a.name for a in admins(c) if a.value("accprofile") == "super_admin"]
    c.ev.note(f"{len(supers)} of {len(admins(c))} administrators use super_admin.")
    return result("Manual", "Involved", "Role-based profiles should limit write scope per team (NOC vs SecOps vs Auditors).",
                  "Review 'config system accprofile'; map admins to minimal roles; avoid all-super_admins.")


@control("FG-2.4.4", "Idle timeout configured", "Medium", D2, "Unattended sessions can be hijacked.")
def c_idle(c):
    values = c.setting("system global", "admintimeout")
    value = int(values[0]) if values and values[0].isdigit() else None
    if value is not None:
        c.ev.note(f"Current value: {value} min; target 10 or less.")
    return verdict(value is not None and 0 < value <= 10,
                   ("Planned", "Auto-logout limits unattended console sessions; 5–10 minutes is typical.", "Keep the timeout at 10 minutes or less."),
                   ("Quick", "The idle timeout is unset or longer than 10 minutes, widening the post-auth misuse window.", "config system global → set admintimeout 5."))


@control("FG-2.4.5", "Only encrypted access channels", "High", D2, "Credentials cross the network in plaintext.")
def c_cleartext(c):
    interfaces = c.entries("system interface")
    if not interfaces:
        c.ev.note("No interfaces found in the file.")
        return result("Manual", "Quick", "Interface access settings could not be evaluated.", "Verify allowaccess excludes http and telnet.")
    bad = interfaces_with(c, interfaces, ("http", "telnet"))
    if not bad:
        c.ev.note(f"Checked {len(interfaces)} interface(s); none allows http or telnet.")
    return verdict(not bad,
                   ("Planned", "No HTTP/Telnet detected on interfaces; encrypted channels enforced.", "Continue to prefer SSH keys + TLS1.3."),
                   ("Quick", "HTTP/Telnet are insecure; credentials traverse in plaintext and are susceptible to interception.",
                    "Remove http/telnet from allowaccess; keep https/ssh; prefer VPN for mgmt plane."))


@control("FG-2.4.6", "Local-in policies present", "High", D2, "Services on the firewall accept traffic from broader ranges than needed.")
def c_local_in(c):
    entries = c.entries("firewall local-in-policy")
    for e in entries:
        c.ev.header(e)
    c.ev.note(f"{len(entries)} local-in policy entry(ies) found.")
    return verdict(entries,
                   ("Planned", "Local-in policies restrict traffic to the firewall services themselves (GUI, SSH, BGP, etc.).", "Review denies for untrusted sources; log violations."),
                   ("Involved", "Without local-in control, any interface with allowaccess may accept mgmt/services from broader ranges.",
                    "Create local-in-policy denies for external/untrusted sources; allow only mgmt ranges."), "Manual")


@control("FG-2.4.7", "Admin HTTPS port non-default", "Medium", D2, "More automated scanning and login attempts.")
def c_port(c):
    port = " ".join(c.setting("system global", "admin-sport"))
    return verdict(port and port != "443",
                   ("Planned", "Non-default ports reduce noise from internet scanners but are not a security control; keep hardening elsewhere.", "Document non-standard ports for ops."),
                   ("Quick", "Default 443 is common and heavily scanned; moving reduces drive-by probes.", "config system global → set admin-sport <port≠443>."), "Manual")


@control("FG-2.4.8", "Virtual patching on mgmt interface", "High", D2, "Unpatched management-plane CVEs stay exploitable.")
def c_vpatch(c):
    c.ev.note("This cannot be decided from the configuration backup.")
    return result("Manual", "Involved", "IPS-backed virtual patching helps shield known CVEs on the device plane until maintenance windows allow firmware upgrade.",
                  "Apply IPS virtual patches to local-in mgmt flows when available.")


# ---------- High availability
D3 = "High Availability"


def ha_mode(c):
    mode = " ".join(c.setting("system ha", "mode")).lower()
    return mode in ("a-p", "a-a")


@control("FG-2.5.1", "High Availability configured", "High", D3, "A single device failure causes a network outage.")
def c_ha(c):
    return verdict(ha_mode(c),
                   ("Planned", "Active-Passive/Active-Active clusters provide resilience against unit failure and maintenance downtime.", "Validate heartbeat, priority, override, and session-pickup as per design."),
                   ("Involved", "Single device is a single point of failure; consider HA for critical edges.", "Design A-P cluster, cable HA ports, set group name/password/priority."))


@control("FG-2.5.2", "HA interface monitoring on", "High", D3, "Link failures may not trigger failover.")
def c_ha_monitor(c):
    return verdict(ha_mode(c) and c.setting("system ha", "monitor"),
                   ("Planned", "Monitoring uplinks lets the unit failover on link/network loss (not only heartbeat).", "Keep critical uplinks/aggregate members in monitor list."),
                   ("Quick", "Unmonitored links can fail silently while cluster remains on the degraded member.", "config system ha → set monitor <if1> <if2>."))


@control("FG-2.5.3", "Reserved HA management interface", "Medium", D3, "Cluster members may be unreachable during a failover.")
def c_ha_mgmt(c):
    return verdict(c.is_set("system ha", "ha-mgmt-status", "enable"),
                   ("Planned", "Dedicated mgmt interface allows out-of-band access regardless of dataplane state.", "Ensure ha-mgmt-interfaces and routes are set."),
                   ("Involved", "No reserved mgmt reduces operability during failovers or dataplane issues.", "Enable ha-mgmt-status and define ha-mgmt-interfaces."), "Manual")


# ---------- Policy hygiene
D4 = "Policy Hygiene"


def policy_evidence(c, policy, key, hit=True):
    c.ev.header(policy)
    c.ev.setting(policy, "name", hit=False)
    c.ev.setting(policy, key, hit=hit)
    c.ev.mark(policy.start, hit)


def ids(policies):
    names = [p.name for p in policies]
    return ", ".join(names[:30]) + (f" and {len(names) - 30} more" if len(names) > 30 else "")


@control("FG-3.1", "Review unused policies", "Medium", D4, "Stale rules widen access and hide risky matches.")
def c_unused(c):
    c.ev.note(f"{len(c.policies())} enabled policies in the file. Hit counts are not stored in a backup.")
    return result("Manual", "Involved", "Rules with zero hits add noise and may conceal overly broad matches; periodic cleanup improves security and performance.",
                  "Use hitcount in GUI/FAZ; disable or remove stale rules.")


@control("FG-3.2", "Avoid 'ALL' service in policies", "High", D4, "Any protocol is allowed, including ones attackers use.")
def c_all_service(c):
    accept = c.accept_policies()
    bad = [p for p in accept if "ALL" in {v.upper() for v in p.get("service")}]
    for p in bad:
        policy_evidence(c, p, "service")
    c.ev.note(f"{len(bad)} of {len(accept)} enabled accept policies use service ALL" + (f": IDs {ids(bad)}." if bad else "."))
    passed = ("Planned", "Policies specify services explicitly; least-privilege egress/ingress is preserved.", "Maintain service granularity and object reuse.")
    failed = ("Quick", "Service 'ALL' permits any port/protocol and makes rules broader than intended, complicating incident scoping.", "Replace 'ALL' with explicit service groups or app control where possible.")
    if not accept:
        return result("Manual", "Quick", "No enabled accept policies were found to evaluate.", failed[2])
    return verdict(not bad, passed, failed)


@control("FG-3.3", "Deny Tor/malicious/scanner IPs using ISDB", "High", D4, "Traffic to and from known hostile networks is allowed.")
def c_isdb(c):
    c.ev.note("Review deny policies manually for Internet Service Database objects.")
    return result("Manual", "Involved", "ISDB objects track hostile networks (Tor, scanners, botnet C2). Deny rules curb beaconing and exfil attempts.",
                  "Create top-positioned deny policies with ISDB src/dst objects; log violations.")


@control("FG-3.4", "Enable logging on all policies", "High", D4, "Attacks through unlogged rules leave no trace.")
def c_log_policies(c):
    policies = c.policies()
    bad = [p for p in policies if p.value("logtraffic") in ("", "disable")]
    for p in bad:
        policy_evidence(c, p, "logtraffic")
    c.ev.note(f"{len(bad)} of {len(policies)} enabled policies do not set traffic logging" + (f": IDs {ids(bad)}." if bad else "."))
    if not policies:
        return result("Manual", "Quick", "No policies were found to evaluate.", "Ensure 'Log Allowed' and 'Log Violations' are enabled on each rule.")
    return verdict(not bad,
                   ("Planned", "All policies log traffic; telemetry is available for SIEM and incident response.", "Monitor log volume; enable UTM profile logs as well."),
                   ("Quick", "At least one policy lacks logging; blind spots degrade SOC coverage.", "Set 'logtraffic all' on every rule; consider FAZ retention tuning."))


# ---------- Threat protection
D5 = "Threat Protection"


def any_entry(c, block, key, wanted):
    """True when any entry under `block` (at any depth) sets key to one of `wanted`."""
    blocks = c.blocks(block)
    found = False
    for b in blocks:
        for node in b.walk():
            if node.value(key).lower() in wanted:
                found = True
                c.ev.header(node)
                c.ev.setting(node, key)
    if blocks and not found:
        c.ev.header(blocks[0])
        c.ev.note(f"No entry in 'config {block}' has 'set {key} {'|'.join(wanted)}'.")
    return found


def profile_control(fid, title, risk, domain, impact, block, key, wanted, passed, failed, bad="Fail"):
    @control(fid, title, risk, domain, impact)
    def check(c):
        return verdict(any_entry(c, block, key, wanted), passed, failed, bad)
    return check


def on_policies(fid, title, impact, key, passed, failed):
    @control(fid, title, "High", D5, impact)
    def check(c):
        accept = c.accept_policies()
        missing = [p for p in accept if key not in p.settings]
        for p in accept:
            policy_evidence(c, p, key, hit=p in missing)
        c.ev.note(f"{len(accept) - len(missing)} of {len(accept)} enabled accept policies set {key}" + (f"; missing on IDs {ids(missing)}." if missing else "."))
        return verdict(accept and not missing, passed, failed, "Manual")
    return check


profile_control("FG-4.1.1", "Detect botnet connections", "High", D5, "Compromised hosts can talk to command-and-control servers.",
                "ips sensor", "scan-botnet-connections", ("block", "monitor"),
                ("Planned", "IPS detection of C2 chatter blocks compromised hosts from maintaining footholds.", "Prefer 'block' over 'monitor' in production."),
                ("Quick", "Absent botnet scanning leaves outbound C2 undetected until endpoint tooling fires.", "config ips sensor → edit <sensor> → set scan-botnet-connections block."), "Manual")
on_policies("FG-4.1.2", "Apply IPS profile to policies", "Exploits pass through uninspected.", "ips-sensor",
            ("Planned", "Attaches IPS to flows to inspect protocol misuse and CVE signatures.", "Ensure latest signature DB; tune overrides for false positives."),
            ("Involved", "Some or all accept policies have no IPS; that traffic bypasses exploit inspection.", "Add 'set ips-sensor <sensor>' to relevant allow rules."))
profile_control("FG-4.2.1", "Antivirus definition push updates", "High", D5, "Known malware may not be detected.",
                "system autoupdate schedule", "status", ("enable",),
                ("Planned", "Background updates keep signatures current for web/email/file scanning.", "Verify update connectivity and licensing."),
                ("Quick", "Stale signatures allow known malware to slip past file scanners.", "config system autoupdate schedule → set status enable; set frequency automatic."))
on_policies("FG-4.2.2", "Apply AV profile to policies", "Malware downloads are not scanned.", "av-profile",
            ("Planned", "Enables malware scanning on HTTP/SMTP/IMAP/POP3 and file protocols; consider SSL inspection where lawful.", "Tune block lists and filetypes per environment."),
            ("Involved", "Some or all accept policies have no AV profile; malware scanning may be absent on allowed flows.", "Add 'set av-profile <name>' on allow rules."))
profile_control("FG-4.2.3", "Outbreak Prevention database enabled", "High", D5, "New malware campaigns may get through.",
                "antivirus profile", "fortiguard-outbreak-prevention", ("enable", "block"),
                ("Planned", "Blocks emerging outbreaks based on fast-moving FortiGuard intel.", "Retain; ensure licensing."),
                ("Quick", "Without OPDB, zero-day campaigns may evade legacy signatures.", "config antivirus profile → edit <profile> → set fortiguard-outbreak-prevention enable."))
profile_control("FG-4.2.4", "AI/heuristic malware detection", "High", D5, "Novel malware may evade signatures.",
                "antivirus settings", "machine-learning-detection", ("enable",),
                ("Planned", "ML heuristics increase catch rate on polymorphic & novel threats.", "Monitor false positives; exclude critical channels if needed."),
                ("Quick", "Disabling heuristic layers relies on static signatures alone.", "config antivirus settings → set machine-learning-detection enable."))
profile_control("FG-4.2.5", "Grayware detection enabled", "High", D5, "Unwanted software spreads on endpoints.",
                "antivirus profile", "grayware", ("enable",),
                ("Planned", "Blocks PUPs/adware that degrade endpoint hygiene and increase attack surface.", "Keep enabled for standard users; consider exceptions for DevOps sandboxes."),
                ("Quick", "Unchecked grayware increases risk of malvertising and bundlers.", "config antivirus profile → set grayware enable."))
profile_control("FG-4.2.6", "FortiGuard inline sandbox scanning", "High", D5, "Unknown malicious files are delivered before analysis.",
                "system fortiguard", "sandbox-inline-scan", ("enable",),
                ("Planned", "Uploads suspicious files for detonation to block high-risk unknowns inline.", "Ensure bandwidth limits and privacy previews meet policy."),
                ("Involved", "Absent sandbox detonation leaves gaps vs. novel droppers and loaders.", "Enable if licensed; consider FortiSandbox on-prem for sensitive data."), "Manual")
profile_control("FG-4.3.1", "DNS filter blocks botnet domains", "High", D5, "Malware can resolve its command-and-control domains.",
                "dnsfilter profile", "block-botnet", ("enable",),
                ("Planned", "Domain-based C2 blocking is lightweight and effective at the DNS layer.", "Keep botnet categories enabled."),
                ("Quick", "Without DNS-layer blocklists, callbacks may succeed despite IPS/AV misses.", "config dnsfilter profile → edit <profile> → set block-botnet enable."))
profile_control("FG-4.3.2", "Log DNS queries and responses", "Medium", D5, "DNS-based exfiltration goes unnoticed.",
                "dnsfilter profile", "log-all-domain", ("enable",),
                ("Planned", "DNS telemetry is gold for detection of DGA, exfil, and beaconing.", "Forward to FAZ/SIEM; retain ≥90 days."),
                ("Quick", "Without query logs, many threats remain invisible until late kill-chain stages.", "config dnsfilter profile → set log-all-domain enable."), "Manual")
on_policies("FG-4.3.3", "Apply DNS filter on policies", "DNS protection is not enforced on traffic.", "dnsfilter-profile",
            ("Planned", "Binding the profile makes the DNS control effective in flow paths.", "Verify it’s on egress allow rules."),
            ("Involved", "A DNS filter that is not attached provides no enforcement.", "Add 'set dnsfilter-profile <name>' on relevant policies."))


@control("FG-4.4.1", "Block high-risk app categories", "High", D5, "Proxies, P2P and remote tools bypass controls.")
def c_app_block(c):
    c.ev.note("Review application list actions manually.")
    return result("Manual", "Involved", "Peer-to-peer, proxies, and remote admin tools should be blocked by default and allowed only by exception.",
                  "Edit application list(s); set risky categories to Block; log events.")


profile_control("FG-4.4.2", "Block apps on non-default ports", "High", D5, "Applications evade control by switching ports.",
                "application list", "enforce-default-app-port", ("enable",),
                ("Planned", "Prevents protocol evasion by port hopping; forces correct L7 identification.", "Retain; monitor exceptions for legacy apps."),
                ("Quick", "Apps may tunnel over arbitrary ports to evade controls.", "config application list → set enforce-default-app-port enable."))


@control("FG-4.4.3", "Log all Application Control traffic", "High", D5, "Application misuse is not visible.")
def c_app_log(c):
    c.ev.note("Review application list logging manually.")
    return result("Manual", "Quick", "App-layer logs inform usage baselines and anomaly detection.",
                  "Set categories to Monitor or Block (not Allow) and enable logging.")


on_policies("FG-4.4.4", "Apply Application Control on policies", "Application-layer rules are not enforced.", "application-list",
            ("Planned", "Binds L7 detection and policy to the rule path.", "Confirm on outbound browsing and server-to-server segments."),
            ("Involved", "Without binding, rules won’t enforce app-layer intent.", "Add 'set application-list <list>' to policies."))

# ---------- Security fabric
global_enable("FG-5.2.1.1", "Security Fabric configured", "High", "Security Fabric", "Threats are not correlated across devices.",
              "status", "enable", "Planned", "Involved",
              "Fabric links devices for shared telemetry, quarantine automation, and centralized views.",
              "Standalone operation limits unified response and visibility.",
              "Verify root FortiGate/FAZ membership and Fabric connectors.",
              "Enable CSF, set group-name, and onboard downstream devices.", block="system csf")
profile_control("FG-5.1.1", "Compromised Host Quarantine", "High", "Security Fabric", "Infected hosts stay connected until someone reacts.",
                "system automation-action", "action-type", ("quarantine", "quarantine-forticlient", "quarantine-nsx"),
                ("Planned", "Automations isolate offenders quickly based on IOC hits; reduces dwell time.", "Test playbooks with non-destructive mode first."),
                ("Quick", "Without auto-quarantine, containment relies on manual SOC action.", "Add automation-action Quarantine; wire to event handlers."))

# ---------- VPN
D7 = "VPN & Secure Access"


@control("FG-6.1.1", "Trusted cert for SSL VPN portal", "High", D7, "Users can be tricked by impersonated VPN portals.")
def c_vpn_cert(c):
    cert = " ".join(c.setting("vpn ssl settings", "servercert"))
    builtin = cert.lower().startswith(("self", "fortinet_"))
    if builtin:
        c.ev.note(f"'{cert}' is a built-in certificate, not a publicly trusted one.")
    return verdict(cert and not builtin,
                   ("Planned", "Publicly-trusted certificates prevent MITM warnings and enforce TLS trust chains.", "Renew prior to expiry; prefer short-lived ACME where possible."),
                   ("Involved", "Self-signed or factory certificates train users to click through warnings and enable phishing.", "Install CA-signed cert; set servercert; pin intermediate chain."), "Manual")


@control("FG-6.1.2", "Limit SSL VPN TLS versions", "High", D7, "Weak TLS versions expose VPN sessions.")
def c_vpn_tls(c):
    low = c.is_set("vpn ssl settings", "ssl-min-proto-ver", "tls1-2")
    high = c.is_set("vpn ssl settings", "ssl-max-proto-ver", "tls1-3")
    return verdict(low and high,
                   ("Planned", "TLS 1.2–1.3 only prevents legacy downgrade.", "Keep 'algorithm high' to enforce modern ciphers."),
                   ("Quick", "The TLS version range is not explicitly limited to 1.2–1.3.", "set ssl-min-proto-ver tls1-2; set ssl-max-proto-ver tls1-3; set algorithm high."), "Manual")


# ---------- Logging
D8 = "Logging & Reporting"

global_enable("FG-7.1.1", "Event logging enabled", "High", D8, "Changes and failures cannot be traced.",
              "event", "enable", "Planned", "Quick",
              "System events (config, admin, HA, routing) are critical for RCA and compliance.",
              "Without event logs, change tracking and HA issue triage suffer.",
              "Forward to FAZ/SIEM; set alerts for sensitive changes.",
              "config log eventfilter → set event enable.", block="log eventfilter")


@control("FG-7.2.1", "Encrypt log transmission to FAZ/FMGR", "High", D8, "Logs can be read or altered in transit.")
def c_log_encrypt(c):
    on = c.is_set("log fortianalyzer setting", "status", "enable")
    enc = " ".join(c.setting("log fortianalyzer setting", "enc-algorithm")).lower() in ("high", "enable")
    return verdict(on and enc,
                   ("Planned", "Protects confidentiality/integrity of in-flight logs to centralized collectors.", "Rotate certificates/keys periodically."),
                   ("Quick", "Plaintext or unreliable log transport risks tampering and leakage.", "Enable FAZ logging and set enc-algorithm high."))


@control("FG-7.3.1", "Centralized logging & reporting", "High", D8, "Evidence is lost if the device fails or is compromised.")
def c_log_central(c):
    faz = c.is_set("log fortianalyzer setting", "status", "enable")
    syslog = c.is_set("log syslogd setting", "status", "enable")
    return verdict(faz or syslog,
                   ("Planned", "Off-box storage preserves evidentiary logs and enables cross-device analytics.", "Verify reliable mode/queues; size retention."),
                   ("Involved", "Local-only logs can be lost on reboot/failure.", "Configure FAZ or syslogd with reliable/encrypted transport."))


# ---------- Extra hardening
global_enable("FG-X.1", "Disable concurrent admin sessions", "Medium", D2, "Actions cannot be attributed to one person.",
              "admin-concurrent", "disable", "Planned", "Quick",
              "Prevents credentials being used from multiple locations at once.",
              "Concurrent sessions complicate accountability and raise shared-account risks.",
              "Keep admin-concurrent disable.", "config system global → set admin-concurrent disable.", bad="Manual")


@control("FG-X.2", "Admin two-factor enabled", "High", D2, "A stolen password alone is enough to log in.")
def c_mfa(c):
    entries = admins(c)
    missing = []
    for a in entries:
        c.ev.header(a)
        c.ev.setting(a, "two-factor", hit=False)
        if a.value("two-factor") in ("", "disable"):
            missing.append(a.name)
            c.ev.mark(a.start, True)
    if missing:
        c.ev.note("No two-factor for: " + ", ".join(missing) + ".")
    return verdict(entries and not missing,
                   ("Planned", "MFA stops most credential-stuffing and password reuse compromise.", "Prefer TOTP/Push via SAML/Radius to IdP."),
                   ("Involved", "Single-factor admin logins are high risk.", "Enable two-factor per admin, or enforce MFA through an IdP (SAML/RADIUS)."), "Manual")


global_enable("FG-X.3", "SSH strong crypto", "High", D2, "SSH sessions may negotiate weak algorithms.",
              "strong-crypto", "enable", "Planned", "Quick",
              "Modern KEX/ciphers/mac for SSH mitigate downgrade and legacy weaknesses.",
              "Default SSH settings may allow legacy algorithms.",
              "Audit via ssh -Q and nmap --script ssh2-enum-algos.",
              "config system ssh → set strong-crypto enable.", block="system ssh")


# ---------------------------------------------------------------- run
def audit(path, redact_network=False):
    """Audit a config file. Returns {host, source, generated, findings, ...}."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        cfg = Config(handle.read(), redact_network)
    if not any(n.kind == "config" for n in cfg.root.children):
        raise ValueError("This does not look like a FortiGate configuration (no 'config' blocks found).")
    findings = []
    for item in CONTROLS:
        ctx = Ctx(cfg)
        status, fix, description, remediation = item["fn"](ctx)
        evidence = ctx.ev.rows()
        findings.append(dict(
            id=item["id"], title=item["title"], risk=item["risk"], domain=item["domain"],
            impact=item["impact"], status=status, fix=fix, description=description,
            remediation=remediation, evidence=evidence, notes=ctx.ev.notes))
    host = next((b.value("hostname") for b in cfg.blocks("system global") if b.value("hostname")), "FortiGate")
    return dict(host=host, source=os.path.basename(path), redact_network=redact_network,
                generated=datetime.now().strftime("%Y-%m-%d %H:%M:%S"), findings=findings)


def counts(findings):
    return {s: sum(1 for f in findings if f["status"] == s) for s in ("Pass", "Fail", "Manual")}


def score(findings):
    """Pass percentage of the controls that could be decided automatically."""
    n = counts(findings)
    decided = n["Pass"] + n["Fail"]
    return round(100 * n["Pass"] / decided) if decided else 0


def evidence_text(finding):
    out = [f"NOTE: {n}" for n in finding["notes"]]
    previous = None
    for number, text, hit in finding["evidence"]:
        if previous is not None and number > previous + 1:
            out.append("          ...")
        out.append(f"{'>' if hit else ' '} {number:>6} | {text}")
        previous = number
    return "\n".join(out)


def write_results(report, path):
    """Legacy `KEY=value;...` format, one finding per line."""
    keys = (("FINDING_ID", "id"), ("TITLE", "title"), ("DESCRIPTION", "description"), ("RISK", "risk"),
            ("STATUS", "status"), ("FIX_TYPE", "fix"), ("REMEDIATION", "remediation"))
    with open(path, "w", encoding="utf-8") as handle:
        for f in report["findings"]:
            handle.write(";".join(f"{k}={f[v].replace(';', ',')}" for k, v in keys) + "\n")


def main(argv=None):
    from cis_report import save_reports

    parser = argparse.ArgumentParser(description="CIS FortiGate 7.0.x configuration audit")
    parser.add_argument("config")
    parser.add_argument("results", nargs="?", help="optional KEY=value results file")
    parser.add_argument("--out-dir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports"))
    parser.add_argument("--redact-network", action="store_true", help="also replace IPv4 addresses in the reports")
    args = parser.parse_args(argv)
    try:
        report = audit(args.config, args.redact_network)
        paths = save_reports(report, args.out_dir)
        if args.results:
            write_results(report, args.results)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    n = counts(report["findings"])
    print(f"Total checks: {len(report['findings'])}  Pass={n['Pass']}  Fail={n['Fail']}  Manual={n['Manual']}  Score={score(report['findings'])}%")
    for kind, path in paths.items():
        print(f"{kind.upper():4} report: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
