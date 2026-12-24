"""Bonus: live detection on a running capture, and the model behind the incident replay."""
import gzip
import os
import re
import urllib.parse
from collections import deque

from .analyze import SCAN_PORTS, SCANNERS, WEB_ATTACK

LOGIN_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 139: "SMB", 445: "SMB", 3306: "MySQL",
               5432: "PostgreSQL", 5900: "VNC"}
SERVICE_PORT = {"SSH": 22, "FTP": 21, "Telnet": 23}
BACKDOOR = (1524, 6200)
WINDOW, REPEAT, REFUSED = 60, 8, 5


class Detector:
    """Feed packets in; each call returns the new alerts. Every alert is raised once."""

    def __init__(self, target, known_ports=None):
        self.target, self.known = target, known_ports
        self.seen, self.syn, self.tries, self.refused = set(), {}, {}, {}
        self.pending = set()

    def _alert(self, out, key, ts, title, severity, mitre, detail, port=None):
        if key not in self.seen:
            self.seen.add(key)
            out.append({"time": ts, "title": title, "severity": severity, "mitre": mitre,
                        "detail": detail, "port": port})

    @staticmethod
    def _recent(store, key, ts, value):
        q = store.setdefault(key, deque(maxlen=5000))
        q.append((ts, value))
        while q and ts - q[0][0] > WINDOW:
            q.popleft()
        return q

    def feed(self, p):
        ts, src, dst, proto, sp, dp, flags, data = p
        out = []
        if proto != "tcp":
            return out
        if flags & 0x12 == 2 and dst == self.target:
            # Once an alert is raised its counter stops, which keeps large scans fast.
            ports = () if ("scan", src) in self.seen else \
                {v for _, v in self._recent(self.syn, src, ts, dp)}
            if len(ports) >= SCAN_PORTS:
                self._alert(out, ("scan", src), ts, "Port scan", "Medium", "T1046",
                            f"{src} probed {len(ports)} different ports in under {WINDOW} seconds.")
            if dp in LOGIN_PORTS and ("tries", src, dp) not in self.seen and len(self._recent(self.tries, (src, dp), ts, sp)) >= REPEAT:
                name = LOGIN_PORTS[dp]
                self._alert(out, ("tries", src, dp), ts, f"Repeated {name} connections", "High", "T1110",
                            f"{src} opened {REPEAT} or more {name} connections in under {WINDOW} seconds. "
                            "This suggests password guessing; the server log confirms it after collection.", dp)
        elif flags & 0x12 == 2 and src == self.target:
            self.pending.add((sp, dst, dp))
        elif flags & 0x12 == 0x12 and dst == self.target and (dp, src, sp) in self.pending:
            self._alert(out, ("out", src, sp), ts, "Server opened an outbound connection", "High", "T1571",
                        f"The server connected to {src}, port {sp}. This is typical of a reverse shell.", sp)
        if not data:
            return out
        if dst == self.target:
            if dp == 21 and re.match(rb"USER [^\r\n]*:\)", data, re.I):
                self._alert(out, ("ftp", src), ts, "vsftpd backdoor trigger", "Critical", "T1190",
                            f"{src} sent the FTP user name pattern of CVE-2011-2523.", 21)
            m = re.match(rb"(GET|POST|PUT|HEAD|OPTIONS|DELETE) (\S+)", data)
            if m:
                uri = urllib.parse.unquote_plus(m[2].decode("latin-1"))
                agent = re.search(rb"\r\nUser-Agent: ([^\r\n]+)", data, re.I)
                if agent and SCANNERS.search(agent[1].decode("latin-1")):
                    self._alert(out, ("agent", src), ts, "Web scanner", "Medium", "T1595",
                                f"{src} is using '{agent[1].decode('latin-1')[:80]}'.", dp)
                for name, rx in WEB_ATTACK:
                    if rx.search(uri):
                        self._alert(out, ("web", src, name), ts, name, "High", "T1190",
                                    f"{src} requested {uri[:160]}", dp)
                        break
        port, peer = (dp, src) if dst == self.target else (sp, dst)
        if src == self.target:
            if (sp == 21 and data.startswith(b"530")) or (sp == 23 and b"Login incorrect" in data):
                name = LOGIN_PORTS[sp]
                if len(self._recent(self.refused, (dst, sp), ts, 1)) >= REFUSED:
                    self._alert(out, ("refused", dst, sp), ts, f"{name} password guessing", "High", "T1110",
                                f"The server refused {REFUSED} or more {name} logins from {dst}.", sp)
        # Skip the server's own client connections: their local port is random.
        if (port, peer, dp if src == self.target else sp) not in self.pending and (
                port in BACKDOOR or (self.known and port not in self.known)):
            self._alert(out, ("odd", peer, port), ts, f"Session on unexpected port {port}", "Critical", "T1571",
                        f"{peer} is exchanging data with port {port}, "
                        + ("a known backdoor port." if port in BACKDOOR else "which was closed in the baseline."), port)
        return out


# ---- replay ------------------------------------------------------------
GROUPED = {"Failed login", "Web attack", "File change", "Privileged command"}


def event_port(e):
    m = re.search(r"\bport (\d+)", e["text"])
    if e["kind"] == "Network" and m:
        return int(m[1])
    if e["kind"].startswith("Web"):
        return 80
    if e["kind"] == "Exploit attempt":
        return 21
    return SERVICE_PORT.get(e["text"].split(":")[0]) or (21 if e["text"].startswith("FTP") else None)


def storyline(a):
    """Turn analysis.json into replay frames with a playback position in seconds."""
    frames = []
    for e in a.get("events", []):
        if e["investigator"] and e["kind"] != "Exercise note":
            continue
        last = frames[-1] if frames else None
        if (last and e["kind"] in GROUPED and last["kind"] == e["kind"] and last["ip"] == e.get("ip")
                and last["port"] == event_port(e) and e["time"] - last["end"] <= 30):
            last["end"], last["count"] = e["time"], last["count"] + 1
            last["refs"].append(e["ref"])
            continue
        frames.append({"time": e["time"], "end": e["time"], "kind": e["kind"], "text": e["text"],
                       "refs": [e["ref"]], "count": 1, "ip": e.get("ip"), "port": event_port(e),
                       "outbound": e["text"].startswith("outbound"), "findings": []})
    late = {"time": None, "end": None, "kind": "Evidence review", "refs": [], "count": 1, "ip": None,
            "text": "Changes found by comparing the server with its baseline", "port": None,
            "outbound": False, "findings": []}
    for f in a.get("findings", []):
        hits = [x for x in frames if f["time"] and x["time"] <= f["time"] <= x["end"] + 1
                and set(x["refs"]) & set(f["refs"])] or \
               [x for x in frames if f["time"] and set(x["refs"]) & set(f["refs"])
                and abs(x["time"] - f["time"]) <= 1]
        (hits[0] if hits else late)["findings"].append(f)
    if late["findings"]:
        late["refs"] = [r for f in late["findings"] for r in f["refs"]]
        frames.append(late)
    pos, prev = 0.0, None
    for x in frames:
        if prev is not None:
            pos += min(2.0, max(0.6, ((x["time"] or prev) - prev) / 30))
        x["pos"], prev = pos, x["time"] or prev
    return frames


def evidence(case, ref):
    """Look a reference up in the evidence: (file, line text, SHA-256)."""
    m = re.match(r"(.*?)(?::(\d+))?$", ref)
    name, line = m[1], int(m[2] or 0)
    entry = next((e for e in case.evidence() if e["item"] == "evidence/" + name), None)
    if not entry:
        return name, "", ""
    text = ""
    if line:
        path = os.path.join(case.dir, *entry["item"].split("/"))
        with (gzip.open if name.endswith(".gz") else open)(path, "rt", encoding="utf-8", errors="replace") as f:
            text = next((x.rstrip("\n") for n, x in enumerate(f, 1) if n == line), "")
    return name, text, entry["sha256"]
