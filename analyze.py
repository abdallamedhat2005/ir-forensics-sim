"""Parse the collected evidence, rebuild the timeline and derive findings from it."""
import calendar
import glob
import gzip
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone

from . import pcap

MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
SEVERITY = ["Info", "Low", "Medium", "High", "Critical"]
SCAN_PORTS = 15          # distinct ports from one source = port scan
BRUTE_COUNT, BRUTE_WINDOW = 5, 300   # failures from one source within 5 minutes
SCANNERS = re.compile(r"nikto|sqlmap|nmap|dirbuster|gobuster|wpscan|nessus|hydra|ffuf|w3af|zgrab", re.I)
WEB_ATTACK = [
    ("SQL injection pattern", re.compile(r"union\s+(all\s+)?select|'\s*or\s+['\d]|sleep\s*\(", re.I)),
    ("Path traversal / file inclusion", re.compile(r"\.\./|/etc/passwd|php://", re.I)),
    ("Cross-site scripting pattern", re.compile(r"<script|onerror\s*=", re.I)),
    ("Command injection pattern", re.compile(r"[;|`]\s*(cat|id|ls|nc|wget|curl|uname|whoami)\b", re.I)),
    ("PHP-CGI argument injection", re.compile(r"\?-d\s|allow_url_include", re.I)),
]
SYSLOG = re.compile(r"^([A-Z][a-z]{2})\s+(\d+) (\d\d):(\d\d):(\d\d) (\S+) ([^:\[]+)(?:\[\d+\])?: (.*)$")
APACHE = re.compile(r'^(\S+) \S+ \S+ \[(\d+)/(\w{3})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-]\d{4})\] '
                    r'"(\S+) (.*?)(?: HTTP/[\d.]+)?" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?')
VSFTPD = re.compile(r"^\w{3} (\w{3})\s+(\d+) (\d\d):(\d\d):(\d\d) (\d{4}) \[pid \d+\] (?:\[(.*?)\] )?(.*)$")
NOISE = re.compile(r"^/etc/(mtab|adjtime|resolv\.conf|ld\.so\.cache|motd)$|\.pid$")


class Analysis:
    def __init__(self, case):
        self.case = case
        self.events, self.findings, self.limits = [], [], []
        self.fails, self.logins = [], []
        self.iocs = {}
        self.net = None
        self.offset = case.info.get("clock_offset", 0)
        self.tz = case.info.get("target_tz", 0)
        self.target = case.info.get("target", "")
        # With a baseline, anything older than it is earlier history of the machine
        # (syslog has no year, so old entries could otherwise look recent).
        has_base = any("/baseline/" in e["item"] for e in case.evidence())
        self.since = case.info["created"] - 60 if has_base else 0
        self.older = 0

    # ---- helpers -------------------------------------------------------
    def path(self, rel):
        return os.path.join(self.case.dir, "evidence", *rel.split("/"))

    def text(self, rel):
        p = self.path(rel)
        if not os.path.exists(p):
            return None
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()

    def ours(self, ts):
        return any(a - 3 <= ts <= b + 3 for a, b in self.case.info["windows"])

    def local(self, year, mon, day, h, m, s):
        """Target local time -> UTC, corrected by the measured clock difference."""
        return calendar.timegm((year, mon, day, h, m, s)) - self.tz - self.offset

    def event(self, ts, kind, text, ref, **extra):
        e = {"time": ts, "kind": kind, "text": text[:300], "ref": ref,
             "investigator": self.ours(ts), **extra}
        self.events.append(e)
        return e

    def find(self, title, severity, ts, refs, detail, mitre="", confidence="High", stage=""):
        self.findings.append({"title": title, "severity": severity, "time": ts, "refs": refs[:6],
                              "detail": detail, "mitre": mitre, "confidence": confidence,
                              "stage": stage})

    def ioc(self, kind, value, why):
        if value and value != self.target:
            self.iocs.setdefault((kind, value), why)

    # ---- log parsing ---------------------------------------------------
    def logs(self):
        root = self.path("logs")
        for p in sorted(glob.glob(os.path.join(root, "**", "*"), recursive=True)):
            if not os.path.isfile(p):
                continue
            rel = "logs/" + os.path.relpath(p, root).replace(os.sep, "/")
            name = os.path.basename(p)
            if re.match(r"[wb]tmp", name):
                continue
            try:
                op = gzip.open if name.endswith(".gz") else open
                with op(p, "rt", encoding="utf-8", errors="replace") as f:
                    lines = f.read().splitlines()
            except (OSError, EOFError):
                self.limits.append(f"{rel} could not be decompressed and was not analysed")
                continue
            if name.startswith("auth.log"):
                self.auth(lines, rel)
            elif name.startswith("vsftpd"):
                self.vsftpd(lines, rel)
            elif name.startswith("access.log"):
                self.web(lines, rel)

    def syslog_time(self, m):
        mon = MONTHS.get(m[1], 1)
        now = time.gmtime(self.case.info["created"] + 86400 * 2)
        year = now.tm_year - (1 if (mon, int(m[2])) > (now.tm_mon, now.tm_mday) else 0)
        return self.local(year, mon, int(m[2]), int(m[3]), int(m[4]), int(m[5]))

    def failed(self, ts, service, user, ip, ref, count=1):
        e = self.event(ts, "Failed login", f"{service}: failed login for '{user}' from {ip}"
                       + (f" (x{count})" if count > 1 else ""), ref, ip=ip)
        if not e["investigator"] and ts >= self.since:
            self.fails += [(ts, service, user, ip, ref)] * min(count, 1000)

    def login(self, ts, service, user, ip, ref):
        e = self.event(ts, "Login", f"{service}: '{user}' logged in from {ip}", ref, ip=ip)
        if not e["investigator"] and ts >= self.since:
            self.logins.append((ts, service, user, ip, ref))

    def auth(self, lines, rel):
        last = None
        for n, line in enumerate(lines, 1):
            # syslogd writes "HOST last message repeated N times" without a program name.
            m = SYSLOG.match(re.sub(r" last message repeated", " syslogd: last message repeated", line, count=1)
                             if "]: " not in line and "syslogd: " not in line else line)
            if not m:
                continue
            try:
                ts = self.syslog_time(m)
            except ValueError:
                continue
            ref, prog, msg = f"{rel}:{n}", m[7].strip(), m[8]
            r = re.match(r"last message repeated (\d+) times", msg)
            if r:
                if last:
                    self.failed(ts, *last, ref, count=int(r[1]))
                continue
            last = None
            if r := re.match(r"Failed password for (?:invalid user )?(.*) from ([\d.]+) port", msg):
                last = ("SSH", r[1], r[2])
                self.failed(ts, *last, ref)
            elif r := re.match(r"Accepted \S+ for (\S+) from ([\d.]+)", msg):
                self.login(ts, "SSH", r[1], r[2], ref)
            elif "sshd" not in prog and (r := re.search(
                    r"authentication failure;.*rhost=(\S+)(?:\s+user=(\S+))?", msg)):
                service = "Telnet" if "login" in prog + msg[:25] else "FTP" if "ftp" in line else prog
                if service != "FTP":
                    last = (service, r[2] or "unknown", r[1])
                    self.failed(ts, *last, ref)
            elif r := re.match(r"\s*(\S+) : .*USER=(\S+) ; COMMAND=(.*)", msg):
                self.event(ts, "Privileged command", f"sudo by {r[1]} as {r[2]}: {r[3]}", ref)
            elif r := re.match(r"new user: name=([^,]+).*?UID=(\d+)", msg):
                self.event(ts, "Account created", f"new account '{r[1]}' (UID {r[2]})", ref)
            elif r := re.search(r"password changed for (\S+)", msg):
                self.event(ts, "Password changed", f"password changed for '{r[1]}'", ref)
            elif r := re.search(r"\blogin\b.*session opened for user (\S+)", prog + " " + msg):
                self.event(ts, "Login", f"Console/Telnet: session opened for '{r[1]}'", ref)
            elif prog == "su" and (r := re.search(r"session opened for user (\S+) by (\S+)", msg)):
                self.event(ts, "Privileged command", f"su to {r[1]} by {r[2]}", ref)

    def vsftpd(self, lines, rel):
        for n, line in enumerate(lines, 1):
            m = VSFTPD.match(line)
            if not m or m[1] not in MONTHS:
                continue
            ts = self.local(int(m[6]), MONTHS[m[1]], int(m[2]), int(m[3]), int(m[4]), int(m[5]))
            ip = re.search(r'Client "([^"]+)"', m[8])
            ip, ref, user = ip[1] if ip else "?", f"{rel}:{n}", m[7] or "unknown"
            if m[8].startswith("FAIL LOGIN"):
                self.failed(ts, "FTP", user, ip, ref)
            elif m[8].startswith("OK LOGIN"):
                self.login(ts, "FTP", user, ip, ref)
            elif re.match(r"OK (UPLOAD|DOWNLOAD|DELETE)", m[8]):
                self.event(ts, "File transfer", f"FTP by '{user}': {m[8]}", ref)

    def web(self, lines, rel):
        missing, scan, attack = {}, {}, {}
        for n, line in enumerate(lines, 1):
            m = APACHE.match(line)
            if not m or m[3] not in MONTHS:
                continue
            z = m[8]
            zone = (1 if z[0] == "+" else -1) * (int(z[1:3]) * 3600 + int(z[3:5]) * 60)
            ts = calendar.timegm((int(m[4]), MONTHS[m[3]], int(m[2]), int(m[5]), int(m[6]),
                                  int(m[7]))) - zone - self.offset
            if ts < self.since:
                self.older += 1
                continue
            ip, uri, ref = m[1], urllib.parse.unquote_plus(m[10]), f"{rel}:{n}"
            if m[11] == "404":
                missing.setdefault(ip, []).append((ts, ref))
            if (a := m[12]) and SCANNERS.search(a):
                scan.setdefault((ip, a[:120]), []).append((ts, ref))
            for name, rx in WEB_ATTACK:
                if rx.search(uri):
                    attack.setdefault((ip, name), []).append((ts, ref, m[9], uri, m[11]))
                    break
            if m[9] in ("PUT", "DELETE") and m[11].startswith("2"):
                self.event(ts, "Web request", f"{ip} {m[9]} {uri} -> {m[11]}", ref)
        for (ip, agent), hits in scan.items():
            self.event(hits[0][0], "Web scan", f"{ip}: {len(hits)} requests by '{agent}'", hits[0][1])
            self.ioc("User-Agent", agent, "Scanner seen in the web log")
            self.ioc("IP address", ip, "Web scanning")
            self.find("Web scanner activity", "Medium", hits[0][0], [h[1] for h in hits],
                      f"{ip} sent {len(hits)} requests with the scanner User-Agent '{agent}'.",
                      "T1595 Active Scanning", stage="Reconnaissance")
        for ip, hits in missing.items():
            if len(hits) >= 20 and not any(k[0] == ip for k in scan):
                self.find("Web content discovery", "Low", hits[0][0], [h[1] for h in hits],
                          f"{ip} requested {len(hits)} pages that do not exist.",
                          "T1595.003 Wordlist Scanning", "Medium", "Reconnaissance")
        for (ip, name), hits in attack.items():
            for h in hits[:20]:
                self.event(h[0], "Web attack", f"{ip} {name}: {h[2]} {h[3]} -> {h[4]}", h[1])
            self.ioc("IP address", ip, "Web attack requests")
            self.find(f"Web attack attempt: {name}", "High", hits[0][0], [h[1] for h in hits],
                      f"{len(hits)} matching request(s) from {ip}. Example: {hits[0][3][:160]}. "
                      "The log shows the attempt; it does not prove that it succeeded.",
                      "T1190 Exploit Public-Facing Application", "Medium", "Initial access")

    # ---- login analysis ------------------------------------------------
    def credentials(self):
        groups = {}
        for f in self.fails:
            groups.setdefault((f[3], f[1]), []).append(f)
        for (ip, service), items in groups.items():
            items.sort()
            best = j = 0
            for i in range(len(items)):
                while items[i][0] - items[j][0] > BRUTE_WINDOW:
                    j += 1
                best = max(best, i - j + 1)
            if best < BRUTE_COUNT:
                continue
            names = sorted({i[2] for i in items})
            self.ioc("IP address", ip, f"{service} password guessing")
            self.find(f"{service} password guessing", "High", items[0][0], [i[4] for i in items],
                      f"{len(items)} failed logins from {ip} (peak {best} in 5 minutes) for: "
                      + ", ".join(names[:10]), "T1110 Brute Force", stage="Credential access")
            hit = [x for x in sorted(self.logins)
                   if x[3] == ip and x[1] == service and x[0] >= items[0][0]]
            if hit:
                self.ioc("Account", hit[0][2], "Logged in after password guessing")
                self.find(f"Account compromised over {service}", "Critical", hit[0][0],
                          [h[4] for h in hit],
                          f"'{hit[0][2]}' logged in from {ip} after repeated failures from the same address.",
                          "T1078 Valid Accounts", stage="Initial access")

    # ---- network -------------------------------------------------------
    def listening(self, rel):
        t = self.text(rel)
        if t is None:
            return None
        return {int(m[1]): m[2] for m in re.finditer(
            r"^tcp6?\s+\d+\s+\d+\s+\S*:(\d+)\s+\S+\s+LISTEN\s*(.*)$", t, re.M)}

    def network(self):
        files = [e["item"] for e in self.case.evidence() if "/network/" in e["item"]]
        if not files:
            self.limits.append("No packet capture is in this case; network findings are not available")
            return
        known = self.listening("baseline/listening.txt")
        self.net = []
        for item in files:
            ref = item.replace("evidence/", "", 1)
            try:
                s = pcap.summarise(os.path.join(self.case.dir, *item.split("/")))
            except ValueError as e:
                self.limits.append(f"{ref}: {e}")
                continue
            for (src, dst), ports in s.pop("syn").items():
                if len(ports) >= SCAN_PORTS and dst == self.target:
                    first = min(ports.values())
                    self.event(first, "Port scan", f"{src} probed {len(ports)} TCP ports on {dst}", ref)
                    self.ioc("IP address", src, "Port scan source")
                    self.find("Port scan", "Medium", first, [ref],
                              f"{src} probed {len(ports)} different TCP ports on {dst}.",
                              "T1046 Network Service Discovery", stage="Reconnaissance")
            for ts, src, _, user in s["ftp_users"]:
                if ":)" in user:
                    self.event(ts, "Exploit attempt", f"FTP USER '{user}' from {src}", ref)
                    self.ioc("IP address", src, "vsftpd backdoor trigger")
                    self.find("vsftpd 2.3.4 backdoor trigger", "Critical", ts, [ref],
                              f"{src} sent an FTP user name containing ':)', the known trigger of "
                              "CVE-2011-2523.", "T1190 Exploit Public-Facing Application",
                              stage="Initial access")
            odd = {}
            for c in s["connections"]:
                if self.ours(c["time"]) and c["port"] == 22:
                    continue
                if c["client"] == self.target:
                    odd.setdefault(("out", c["server"], c["port"]), []).append(c)
                elif c["server"] == self.target and (
                        c["port"] in (1524, 6200) or (known is not None and c["port"] not in known)):
                    odd.setdefault(("in", c["client"], c["port"]), []).append(c)
            for (way, peer, port), cs in odd.items():
                total = sum(c["sent"] + c["received"] for c in cs)
                if way == "in" and not total:
                    continue        # a scanner's handshake, no data exchanged
                ts = min(c["time"] for c in cs)
                out = way == "out"
                self.event(ts, "Network", f"{'outbound to' if out else 'inbound from'} {peer}, "
                           f"port {port}, {total:,} bytes in {len(cs)} connection(s)", ref)
                self.ioc("IP address", peer, "Unusual connection peer")
                self.ioc("TCP port", str(port), "Outbound from server" if out else "Unexpected service")
                self.find(f"Outbound connection from the server to port {port}" if out else
                          f"Session on unexpected port {port}", "High" if out else "Critical", ts, [ref],
                          (f"The server opened {len(cs)} connection(s) to {peer}:{port} ({total:,} bytes). "
                           "A server that starts connections to the attacker's side is typical of a "
                           "reverse shell; confirm with Follow TCP Stream in Wireshark." if out else
                           f"{peer} exchanged {total:,} bytes with port {port}, "
                           + ("a known backdoor port." if port in (1524, 6200) else
                              "which was not listening in the baseline.")),
                          "T1571 Non-Standard Port", "Medium" if out else "High",
                          "Command and control")
            self.net.append({"file": ref, **s})
        if known is None:
            self.limits.append("No baseline: unexpected ports could not be compared")

    # ---- host changes --------------------------------------------------
    def host(self):
        now, before = self.listening("volatile/listening.txt"), self.listening("baseline/listening.txt")
        if now is not None and before is not None:
            for port in sorted(set(now) - set(before)):
                self.ioc("TCP port", str(port), "New listening port")
                self.find(f"New listening port {port}", "High", None, ["volatile/listening.txt"],
                          f"Port {port} ({now[port].strip() or 'unknown process'}) is open now and was "
                          "not open in the baseline.", "T1571 Non-Standard Port", stage="Persistence")
        old, new = self.text("baseline/accounts.txt"), self.text("system/accounts.txt")
        if old and new:
            had = {x.split(":")[0] for x in old.splitlines()}
            for line in new.splitlines():
                f = line.split(":")
                if len(f) > 2 and f[0] not in had:
                    ts = next((e["time"] for e in self.events if e["kind"] == "Account created"
                               and f"'{f[0]}'" in e["text"]), None)
                    self.ioc("Account", f[0], "Created during the incident")
                    self.find(f"New local account '{f[0]}'", "Critical" if f[2] == "0" else "High", ts,
                              ["system/accounts.txt"], f"The account (UID {f[2]}) is not in the baseline.",
                              "T1136.001 Create Account: Local Account", stage="Persistence")
        for name, title, mitre in (("cron.txt", "Scheduled task changed", "T1053.003 Cron"),
                                   ("setuid.txt", "New setuid program", "T1548.001 Setuid and Setgid")):
            a, b = self.text("baseline/" + name), self.text("system/" + name)
            if a is not None and b is not None:
                add = [x for x in b.splitlines() if x.strip() and x not in set(a.splitlines())
                       and not x.startswith(("total ", "d"))]
                if add:
                    self.find(title, "High", None, ["system/" + name], "Added: " + " | ".join(add[:5]),
                              mitre, stage="Persistence")
        self.files()
        sizes = [dict(reversed(x.split("|", 1)) for x in (self.text(p + "/log_sizes.txt") or "").splitlines()
                      if "|" in x) for p in ("baseline", "system")]
        if all(sizes):
            for p in ("/var/log/auth.log", "/var/log/syslog", "/var/log/vsftpd.log",
                      "/var/log/apache2/access.log"):
                if p in sizes[0] and int(sizes[1].get(p, 0)) < int(sizes[0][p]):
                    self.find(f"Log shrank: {p}", "Medium", None, ["system/log_sizes.txt"],
                              f"{sizes[0][p]} bytes in the baseline, {sizes[1].get(p, 'missing')} now. "
                              "Either normal rotation or deliberate clearing; check for a rotated copy.",
                              "T1070.002 Clear Linux System Logs", "Low", "Defense evasion")

    def files(self):
        def load(rel):
            t = self.text(rel)
            return None if t is None else {x[66:]: x[:64] for x in t.splitlines()
                                           if re.match(r"[0-9a-f]{64} [ *]/", x)}
        old, new = load("baseline/file_hashes.txt"), load("system/file_hashes.txt")
        if not old or not new:
            self.limits.append("No file baseline: changed files could not be identified")
            return
        meta = {}
        for x in (self.text("system/file_meta.txt") or "").splitlines():
            f = x.split("|", 4)
            if len(f) == 5 and f[0].isdigit():
                meta[f[4]] = (int(f[0]) - self.offset, f[1])
        groups = {"New": sorted(set(new) - set(old)), "Deleted": sorted(set(old) - set(new)),
                  "Modified": sorted(p for p in new if p in old and new[p] != old[p])}
        for word, paths in groups.items():
            paths = [p for p in paths if not NOISE.search(p)]
            if not paths:
                continue
            times = []
            for p in paths[:200]:
                ts, owner = meta.get(p, (None, "?"))
                if ts and word != "Deleted":
                    times.append(ts)
                    self.event(ts, "File change", f"{word} file {p} (owner {owner})",
                               "system/file_meta.txt")
                if word != "Deleted" and not p.endswith("history"):
                    self.ioc("File SHA-256", f"{new[p]}  {p}", f"{word} file")
            binary = any(p.startswith(("/bin", "/sbin", "/usr", "/lib")) for p in paths)
            web = any(p.startswith("/var/www") and p.endswith(".php") for p in paths) and word == "New"
            self.find(f"{word} files on the server ({len(paths)})",
                      "Critical" if binary or web else "High" if word == "Modified" else "Medium",
                      min(times) if times else None, ["system/file_hashes.txt"],
                      ", ".join(paths[:12]) + (" ..." if len(paths) > 12 else ""),
                      "T1505.003 Web Shell" if web else "T1565.001 Stored Data Manipulation",
                      "Medium", "Impact")

    # ---- conclusion ----------------------------------------------------
    def conclude(self):
        access = [f for f in self.findings if f["stage"] == "Initial access"]
        sessions = [f for f in self.findings if f["stage"] == "Command and control"]
        strong = [f for f in access if f["severity"] == "Critical"]
        if strong:
            f = min(strong, key=lambda x: x["time"] or 9e12)
            fixes = {"vsftpd": "The server ran a vsftpd build that contains a public backdoor.",
                     "Account": "The service accepted unlimited password attempts and the account "
                                "had a guessable password."}
            why = next((v for k, v in fixes.items() if f["title"].startswith(k)), "")
            cause = f"Most likely initial access: {f['title']}. {f['detail']} {why}"
            if sessions and f["title"].startswith("vsftpd"):
                cause += " A session on an unexpected port supports this."
            level = f["confidence"]
        elif sessions:
            f = min(sessions, key=lambda x: x["time"] or 9e12)
            cause = (f"An interactive or unexpected session was found ({f['title']}), but the evidence "
                     "does not show which service was exploited first. Review the packets just before "
                     "this time in Wireshark.")
            level = "Medium"
        elif access:
            cause = "Attack attempts were found, but no evidence that any of them succeeded."
            level = "Medium"
        else:
            cause = "The collected evidence does not establish a root cause."
            level = "Low"
        stages = {f["stage"] for f in self.findings}
        compromised = bool(strong or sessions)
        changed = bool({"Persistence", "Impact"} & stages)
        impact = [
            ("Confidentiality", "High" if compromised else "None observed",
             "Unauthorised access to the server was possible" if compromised else "No confirmed access"),
            ("Integrity", "High" if compromised and changed else "Medium" if changed else "None observed",
             "Files, accounts or services differ from the baseline" if changed else
             "No difference from the baseline was detected"),
            ("Availability", "Not assessed", "The tool does not measure service downtime"),
        ]
        top = max((SEVERITY.index(f["severity"]) for f in self.findings), default=0)
        return {"root_cause": cause.strip(), "root_confidence": level, "impact": impact,
                "severity": SEVERITY[top], "compromised": compromised}

    def run(self):
        self.logs()
        self.credentials()
        self.network()
        self.host()
        for s in self.case.info["steps"]:
            self.event(s["time"], "Exercise note", s["text"], "case.json")
            self.events[-1]["investigator"] = True
        if not self.case.evidence():
            self.limits.append("No evidence has been collected")
        self.events.sort(key=lambda e: e["time"])
        self.findings.sort(key=lambda f: (-SEVERITY.index(f["severity"]), f["time"] or 9e12))
        for i, f in enumerate(self.findings, 1):
            f["id"] = f"F-{i:02d}"
        # The timeline keeps attack-window events; older history is only counted.
        start = min([f["time"] for f in self.findings if f["time"]] +
                    [s["time"] for s in self.case.info["steps"]] + [self.case.info["created"]])
        start = max(start, self.since + 60) if self.since else start
        kept = [e for e in self.events if e["time"] >= start - 60]
        result = {"generated": time.time(), "events": kept, "older_events": len(self.events) - len(kept) + self.older,
                  "findings": self.findings, "limits": self.limits, "network": self.net or [],
                  "iocs": [{"type": k[0], "value": k[1], "why": w} for k, w in self.iocs.items()],
                  **self.conclude()}
        self.case.write_json("analysis.json", result)
        self.case.record("ANALYSED", "analysis.json",
                         sha256_of(os.path.join(self.case.dir, "analysis.json")))
        return result


def sha256_of(p):
    from .case import sha256_file
    return sha256_file(p)


def fmt(ts):
    return "-" if not ts else datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
