"""Self-tests. They use tiny hand-written samples in a temporary folder, never a real case."""
import os
import shutil
import stat
import struct
import tempfile
import time
import unittest
from unittest import mock

from forensics import analyze, collect, live, pcap, report
from forensics.case import Case

T, K = "192.168.56.101", "192.168.56.1"


def packet(ts, src, dst, sp, dp, flags, data=b""):
    ip = lambda a: bytes(map(int, a.split(".")))
    tcp = struct.pack("!HHIIBBHHH", sp, dp, 0, 0, 5 << 4, flags, 1024, 0, 0) + data
    d = b"\0" * 12 + b"\x08\0" + struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0) + ip(src) + ip(dst) + tcp
    return struct.pack("<IIII", int(ts), 0, len(d), len(d)) + d


def pcap_bytes(packets):
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(packets)


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(self.clean)
        self.case = Case(self.dir, "TEST", target=T, investigator="Tester")

    def clean(self):
        for r, _, fs in os.walk(self.dir):
            for f in fs:
                os.chmod(os.path.join(r, f), stat.S_IWRITE | stat.S_IREAD)
        shutil.rmtree(self.dir)

    def add(self, rel, text):
        self.case.add_evidence(rel, text if isinstance(text, bytes) else text.encode(), T, "test")

    def titles(self):
        self.result = analyze.Analysis(self.case).run()
        return [f["title"] for f in self.result["findings"]]

    def stamp(self, n=0):
        return time.strftime("%b %d %H:%M:%S", time.gmtime(self.now + n))

    @property
    def now(self):
        return int(self.case.info["created"]) + 10


class CustodyTests(Base):
    def test_untouched_evidence_verifies(self):
        self.add("logs/a", "hello")
        self.assertEqual(self.case.verify(), [])

    def test_changed_evidence_is_detected(self):
        self.add("logs/a", "hello")
        p = os.path.join(self.case.dir, "evidence", "logs", "a")
        os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        with open(p, "w") as f:
            f.write("changed")
        self.assertIn("hash mismatch: evidence/logs/a", self.case.verify())

    def test_altered_custody_log_is_detected(self):
        self.add("logs/a", "hello")
        with open(self.case.custody_path) as f:
            s = f.read()
        with open(self.case.custody_path, "w") as f:
            f.write(s.replace("Tester", "Other"))
        self.assertTrue(self.case.verify())

    def test_evidence_is_never_overwritten(self):
        self.add("logs/a", "one")
        self.add("logs/a", "two")
        self.assertEqual(len(self.case.evidence()), 2)
        self.assertEqual(self.case.verify(), [])


class CollectTests(Base):
    def test_only_private_targets(self):
        self.assertEqual(collect.check_target(T), T)
        for bad in ("8.8.8.8", "127.0.0.1", "example.com", ""):
            with self.assertRaises(ValueError):
                collect.check_target(bad)

    def test_full_collection_with_fake_server(self):
        def run(cmd, sudo=True, timeout=300):
            if cmd.startswith("date '+%s %z'"):
                return f"{int(time.time()) + 60} -0500\n".encode(), 0, ""
            if cmd == collect.LOG_FIND:
                return b"/var/log/auth.log\n/var/log/apache2/access.log\n", 0, ""
            return b"data\n", 0, ""
        remote = mock.Mock(ip=T, run=run)
        collect.baseline(self.case, remote, lambda _: None)
        collect.collect(self.case, remote, lambda _: None)
        items = [e["item"] for e in self.case.evidence()]
        self.assertIn("evidence/logs/apache2/access.log", items)
        self.assertLess(items.index("evidence/volatile/connections.txt"), items.index("evidence/logs/auth.log"))
        self.assertAlmostEqual(self.case.info["clock_offset"], 60, delta=2)
        self.assertEqual(self.case.info["target_tz"], -18000)
        with self.assertRaises(RuntimeError):
            collect.collect(self.case, remote, lambda _: None)

    def test_password_is_not_on_the_command_line(self):
        r = collect.Remote(T, "msfadmin", "s3cret", "kh")
        def login(argv, **_):
            open(r.tmp + "/s", "w").close()        # ssh creates its socket after the login
            return mock.Mock(poll=lambda: None)
        with mock.patch.object(collect.shutil, "which", return_value="x"), \
                mock.patch.object(collect.subprocess, "Popen", side_effect=login) as master, \
                mock.patch.object(collect.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout=b"", stderr=b"")
            r.run("id")
            r.run("id")
            r.close()
        self.assertEqual(master.call_count, 1)      # one login serves every command
        for call in (master, run):
            self.assertNotIn("s3cret", " ".join(call.call_args[0][0]))


class AnalysisTests(Base):
    def ssh(self, fails, accepted=True):
        lines = [f"{self.stamp(i)} srv sshd[1]: Failed password for msfadmin from {K} port 4000 ssh2" for i in range(fails)]
        if accepted:
            lines.append(f"{self.stamp(fails)} srv sshd[1]: Accepted password for msfadmin from {K} port 4001 ssh2")
        return "\n".join(lines)

    def test_password_guessing_then_login(self):
        self.add("logs/auth.log", self.ssh(6))
        t = self.titles()
        self.assertIn("SSH password guessing", t)
        self.assertIn("Account compromised over SSH", t)
        self.assertTrue(self.result["compromised"])

    def test_few_failures_are_not_an_attack(self):
        self.add("logs/auth.log", self.ssh(3))
        self.assertEqual(self.titles(), [])
        self.assertFalse(self.result["compromised"])

    def test_repeated_message_is_counted(self):
        self.add("logs/auth.log", self.ssh(1, False) + f"\n{self.stamp(5)} srv last message repeated 5 times")
        self.assertIn("SSH password guessing", self.titles())

    def test_investigator_logins_are_ignored(self):
        self.case.info["windows"].append([self.now - 1, self.now + 30])
        self.add("logs/auth.log", self.ssh(6))
        self.assertEqual(self.titles(), [])

    def test_history_before_the_baseline_is_ignored(self):
        self.add("baseline/accounts.txt", "root:x:0:0::/root:/bin/bash\n")
        old = time.strftime("%b %d %H:%M:%S", time.gmtime(self.now - 40 * 86400))
        self.add("logs/auth.log", "\n".join([f"{old} srv sshd[1]: Failed password for root from {K} port 1 ssh2"] * 9))
        self.assertEqual(self.titles(), [])

    def test_time_zone_and_clock_correction(self):
        self.case.info.update(target_tz=-18000, clock_offset=60)
        a = analyze.Analysis(self.case)
        self.assertEqual(a.local(2026, 1, 1, 7, 1, 0), a.local(2026, 1, 1, 7, 0, 0) + 60)
        self.assertEqual(analyze.fmt(a.local(2026, 1, 1, 7, 1, 0)), "2026-01-01 12:00:00")

    def test_web_scanner_and_injection(self):
        when = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(self.now))
        self.add("logs/apache2/access.log",
                 f'{K} - - [{when}] "GET /x HTTP/1.1" 404 10 "-" "Nikto/2.5"\n'
                 f'{K} - - [{when}] "GET /p?id=1%27+union+select+1 HTTP/1.1" 200 10 "-" "Mozilla"')
        t = self.titles()
        self.assertIn("Web scanner activity", t)
        self.assertIn("Web attack attempt: SQL injection pattern", t)
        self.assertFalse(self.result["compromised"])

    def test_host_changes(self):
        for rel, acc, h in (("baseline", "", "a"), ("system", "eve:x:1005:1005::/home/eve:/bin/sh\n", "b")):
            self.add(rel + "/accounts.txt", "root:x:0:0::/root:/bin/bash\n" + acc)
            self.add(rel + "/file_hashes.txt", h * 64 + "  /etc/hosts\n")
        head = "tcp        0      0 0.0.0.0:{}      0.0.0.0:*      LISTEN      99/x\n"
        self.add("baseline/listening.txt", head.format(22))
        self.add("volatile/listening.txt", head.format(22) + head.format(5555))
        t = self.titles()
        for x in ("New local account 'eve'", "Modified files on the server (1)", "New listening port 5555"):
            self.assertIn(x, t)

    def test_network_rules(self):
        n = self.now
        ps = [packet(n, K, T, 40000, p, 2) for p in range(1, 31)]
        ps += [packet(n + 5, T, K, 50000, 9001, 2), packet(n + 5, K, T, 9001, 50000, 0x12),
               packet(n + 6, K, T, 9001, 50000, 0x18, b"hello")]
        self.add("network/capture.pcap", pcap_bytes(ps))
        t = self.titles()
        self.assertIn("Port scan", t)
        self.assertIn("Outbound connection from the server to port 9001", t)

    def test_connection_byte_counts(self):
        self.add("network/capture.pcap", pcap_bytes([
            packet(1, K, T, 5, 80, 2), packet(1, T, K, 80, 5, 0x12), packet(2, K, T, 5, 80, 0x18, b"abc")]))
        s = pcap.summarise(os.path.join(self.case.dir, "evidence", "network", "capture.pcap"))
        self.assertEqual((s["connections"][0]["port"], s["connections"][0]["sent"]), (80, 3))


class BonusTests(Base):
    def alerts(self, packets, known=None):
        p = os.path.join(self.dir, "x.pcap")
        with open(p, "wb") as f:
            f.write(pcap_bytes(packets))
        d = live.Detector(T, known)
        return [a["title"] for x in pcap.packets(p) for a in d.feed(x)]

    def test_follower_reads_a_growing_file(self):
        p, raw = os.path.join(self.dir, "x.pcap"), pcap_bytes([packet(1, K, T, 5, 80, 2), packet(2, K, T, 6, 80, 2)])
        with open(p, "wb") as w:
            f = pcap.Follower(p)
            self.addCleanup(f.close)
            got = []
            for part in (raw[:10], raw[10:50], raw[50:-5], raw[-5:]):
                w.write(part)
                w.flush()
                got.append(len(list(f.poll())))
        self.assertEqual(got, [0, 0, 1, 1])

    def test_live_rules_alert_once(self):
        self.assertEqual(self.alerts([packet(1, K, T, 5, p, 2) for p in range(100, 160)]), ["Port scan"])
        self.assertEqual(self.alerts([packet(i, K, T, 5000 + i, 22, 2) for i in range(20)]),
                         ["Repeated SSH connections"])
        self.assertEqual(self.alerts([packet(i, T, K, 21, 5, 0x18, b"530 Login incorrect.") for i in range(9)]),
                         ["FTP password guessing"])

    def test_normal_use_raises_no_alert(self):
        self.assertEqual(self.alerts([
            packet(1, K, T, 5, 80, 2), packet(1, T, K, 80, 5, 0x12),
            packet(2, K, T, 5, 80, 0x18, b"GET /index.html HTTP/1.1\r\nUser-Agent: Firefox\r\n\r\n"),
            packet(3, T, K, 80, 5, 0x18, b"HTTP/1.1 200 OK")], {22, 80}), [])

    def test_outbound_and_unexpected_port(self):
        self.assertEqual(self.alerts([packet(1, T, K, 50000, 9001, 2), packet(1, K, T, 9001, 50000, 0x12),
                                      packet(2, T, K, 50000, 9001, 0x18, b"x")], {22}),
                         ["Server opened an outbound connection"])
        self.assertEqual(self.alerts([packet(2, K, T, 5, 7777, 0x18, b"x")], {22}),
                         ["Session on unexpected port 7777"])

    def test_storyline_groups_events_and_links_evidence(self):
        self.add("logs/auth.log", AnalysisTests.ssh(self, 6))
        self.titles()
        frames = live.storyline(self.result)
        self.assertEqual([(f["kind"], f["count"]) for f in frames], [("Failed login", 6), ("Login", 1)])
        self.assertEqual([f["findings"][0]["severity"] for f in frames], ["High", "Critical"])
        name, line, sha = live.evidence(self.case, frames[0]["refs"][0])
        self.assertIn("Failed password", line)
        self.assertEqual(sha, self.case.evidence()[0]["sha256"])


class ReportTests(Base):
    def test_report_sections_and_escaping(self):
        self.case.info["description"] = "<script>alert(1)</script>"
        self.add("logs/auth.log", AnalysisTests.ssh(self, 6))
        self.titles()
        files = report.generate(self.case, lambda _: None)
        with open(files[0], encoding="utf-8") as f:
            page = f.read()
        for x in ("Executive summary", "Incident timeline", "Indicators of compromise", "Root cause", "Chain of custody"):
            self.assertIn(x, page)
        self.assertNotIn("<script>", page)
        for p in files:
            self.assertGreater(os.path.getsize(p), 2000)

    def test_empty_case_claims_nothing(self):
        self.titles()
        self.assertIn("does not establish a root cause", self.result["root_cause"])


class AttackTests(Base):
    def test_menu_and_labels(self):
        from forensics import attack
        keys = [k for k, _ in attack.MENU]
        self.assertEqual(keys[0], "scan")
        for k in ("scan", "webscan", "vsftpd", "brute", "account", "suid", "cron", "listener"):
            self.assertIn(k, keys)
            self.assertTrue(attack.label(k))

    def test_attacks_reject_public_targets(self):
        from forensics import attack
        for bad in ("8.8.8.8", "127.0.0.1"):
            for fn in (attack.port_scan, attack.vsftpd_backdoor, attack.web_scan):
                with self.assertRaises(ValueError):
                    fn(bad, lambda _: None)
            with self.assertRaises(ValueError):
                attack.brute_force(bad, "kh", lambda _: None)

    def test_web_scan_sends_scanner_and_injection_requests(self):
        from forensics import attack
        reqs = []

        class FakeConn:
            def __init__(self, ip, port, timeout=0):
                pass

            def request(self, method, path, headers=None):
                reqs.append((path, (headers or {}).get("User-Agent", "")))

            def getresponse(self):
                return mock.Mock(read=lambda: b"")

            def close(self):
                pass

        with mock.patch.object(attack.http.client, "HTTPConnection", FakeConn):
            attack.web_scan(T, lambda _: None)
        self.assertTrue(all("Nikto" in ua for _, ua in reqs))
        joined = " ".join(p for p, _ in reqs)
        self.assertIn("etc/passwd", joined)
        self.assertIn("OR%20%271", joined)

    def test_brute_force_makes_repeated_attempts(self):
        from forensics import attack
        calls = []
        with mock.patch.object(attack.subprocess, "run",
                               side_effect=lambda *a, **k: calls.append(a) or mock.Mock(returncode=255)), \
                mock.patch.object(attack.os, "chmod"):
            attack.brute_force(T, "kh", lambda _: None, attempts=6)
        self.assertEqual(len(calls), 6)

    def test_port_scan_fallback_touches_many_ports(self):
        from forensics import attack
        touched = []

        class FakeSock:
            def settimeout(self, _):
                pass

            def connect_ex(self, addr):
                touched.append(addr[1])
                return 1        # closed

            def close(self):
                pass

        with mock.patch.object(attack.shutil, "which", return_value=None), \
                mock.patch.object(attack.socket, "socket", return_value=FakeSock()):
            attack.port_scan(T, lambda _: None)
        self.assertGreater(len(touched), analyze.SCAN_PORTS)

    def test_persist_runs_the_command(self):
        from forensics import attack
        seen = {}

        def run(cmd, sudo=True, timeout=180):
            seen["cmd"] = cmd
            return b"backdoor:x:0:0:::/bin/sh\n", 0, ""
        logs = []
        attack.persist("account", mock.Mock(run=run), logs.append)
        self.assertIn("useradd", seen["cmd"])
        self.assertTrue(any("backdoor" in m for m in logs))

    def test_persist_rejects_unknown_key(self):
        from forensics import attack
        with self.assertRaises(ValueError):
            attack.persist("nope", mock.Mock(), lambda _: None)


if __name__ == "__main__":
    unittest.main()
