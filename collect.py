"""Read-only evidence collection from the lab target over SSH, and packet capture."""
import ipaddress
import os
import shlex
import shutil
import signal
import subprocess
import tempfile
import time

# Metasploitable 2 runs a 2008 OpenSSH, so its old algorithms must be allowed.
SSH_OPTS = ["-o", "HostKeyAlgorithms=+ssh-rsa",
            "-o", "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
            "-o", "Ciphers=+aes128-cbc", "-o", "MACs=+hmac-sha1",
            "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
            "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=8",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3",
            "-o", "NumberOfPasswordPrompts=1"]

ASKPASS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "askpass.sh")

HASH_DIRS = ("/etc /bin /sbin /usr/bin /usr/sbin /usr/local /lib/security "
             "/var/www /root /home /var/spool/cron /tmp")
FIND = f"find {HASH_DIRS} -xdev -type f -size -20000k"

# Order of volatility (RFC 3227): the data that disappears first is taken first.
VOLATILE = [
    ("date.txt", "date '+%s %z %Y'; date; uptime"),
    ("connections.txt", "netstat -anp"),
    ("listening.txt", "netstat -tlnp"),
    ("processes.txt", "ps auxww"),
    ("arp_routes.txt", "arp -an; route -n"),
    ("sessions.txt", "who -a; w"),
    ("open_files.txt", "lsof -n -P 2>/dev/null"),
    ("modules.txt", "lsmod"),
]
SYSTEM = [
    ("system.txt", "uname -a; cat /etc/issue; hostname; ifconfig -a"),
    ("logins.txt", "last -a -i; echo; lastb -a -i 2>/dev/null"),
    ("accounts.txt", "cat /etc/passwd"),
    ("cron.txt", "cat /etc/crontab; ls -la /etc/cron.*; "
                 "for f in /var/spool/cron/crontabs/*; do echo \"## $f\"; cat \"$f\"; done"),
    ("setuid.txt", "find / -xdev -perm -4000 -type f"),
    ("histories.txt", "for f in /root/.bash_history /home/*/.bash_history; do "
                      "[ -f \"$f\" ] && echo \"## $f\" && cat \"$f\"; done; true"),
    ("file_hashes.txt", FIND + " -exec sha256sum {} +"),
    ("file_meta.txt", FIND + " -exec stat -c '%Y|%U|%a|%s|%n' {} +"),
    ("log_sizes.txt", "find /var/log -type f -exec stat -c '%s|%n' {} +"),
]
LOG_FIND = ("find /var/log -type f \\( -name 'auth.log*' -o -name 'syslog*' -o -name 'messages*' "
            "-o -name 'daemon.log*' -o -name 'vsftpd.log*' -o -name 'access.log*' "
            "-o -name 'error.log*' -o -name 'proftpd*' -o -name 'log.smbd*' "
            "-o -name 'wtmp*' -o -name 'btmp*' \\) -size -50000k")


def check_target(ip):
    """Only private lab addresses are accepted."""
    a = ipaddress.ip_address(ip.strip())
    if a.version != 4 or not a.is_private or a.is_loopback or a.is_unspecified or a.is_link_local:
        raise ValueError("Target must be a private IPv4 address inside your isolated lab")
    return str(a)


class Remote:
    def __init__(self, ip, user, password, known_hosts):
        self.ip, self.user, self.password = check_target(ip), user, password
        if not user or user.startswith("-"):
            raise ValueError("Enter the target's SSH user")
        self.known_hosts, self.master, self.tmp = known_hosts, None, None

    def _args(self, *extra):
        return ["ssh", *SSH_OPTS, "-o", f"UserKnownHostsFile={self.known_hosts}",
                "-o", f"ControlPath={self.tmp}/s", *extra, f"{self.user}@{self.ip}"]

    def _env(self):
        return {**os.environ, "LAB_SSH_PASS": self.password, "SSH_ASKPASS": ASKPASS,
                "SSH_ASKPASS_REQUIRE": "force"}

    @staticmethod
    def _problem(err):
        return ("Wrong SSH user or password" if "Permission denied" in err else
                "The target's SSH host key changed" if "IDENTIFICATION HAS CHANGED" in err else
                err or "SSH connection failed")

    def open(self):
        """Log in once and share that login: the old server takes about 10 s for each new one."""
        if self.master and self.master.poll() is None:
            return
        if not shutil.which("ssh"):
            raise RuntimeError("ssh is not installed - run ./setup.sh first")
        self.close()
        os.chmod(ASKPASS, 0o755)
        self.tmp = tempfile.mkdtemp(prefix="ir")
        self.master = subprocess.Popen(self._args("-M", "-N"), stdin=subprocess.DEVNULL, env=self._env(),
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        end = time.time() + 60
        while not os.path.exists(self.tmp + "/s"):
            if self.master.poll() is not None:
                err = self.master.stderr.read().decode(errors="replace").strip()
                self.close()
                raise RuntimeError(self._problem(err))
            if time.time() > end:
                self.close()
                raise RuntimeError("The SSH login took too long")
            time.sleep(.1)

    def close(self):
        if self.master and self.master.poll() is None:
            self.master.terminate()
            self.master.wait(10)
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)
        self.master = self.tmp = None

    def run(self, command, sudo=True, timeout=180):
        self.open()
        stdin = b""
        remote = command
        if sudo and self.user != "root":
            remote = "sudo -S -p '' sh -c " + shlex.quote("( " + command + " ) </dev/null")
            stdin = self.password.encode() + b"\n"
        p = subprocess.run([*self._args(), remote], input=stdin, capture_output=True, timeout=timeout,
                           env=self._env())
        err = p.stderr.decode(errors="replace").strip()
        if p.returncode == 255:
            raise RuntimeError(self._problem(err))
        return p.stdout, p.returncode, err


def _take(case, remote, folder, items, log):
    for name, cmd in items:
        out, code, err = remote.run(cmd)
        if not out:
            log(f"  - {name}: nothing returned{' (' + err + ')' if err else ''}")
            case.record("NOT AVAILABLE", f"{folder}/{name}", source=remote.ip, method=cmd)
            continue
        case.add_evidence(f"{folder}/{name}", out, remote.ip, cmd)
        note = f" (exit {code}, may be partial)" if code else ""
        log(f"  + {folder}/{name}  {len(out):,} bytes{note}")


def _window(case, start):
    """Remember when we were on the target, so our own logins are not blamed on the attacker."""
    case.info["windows"].append([start, time.time()])
    case.save()


def clock(case, remote):
    remote.run("true", sudo=False)     # log in first, so the login time is not measured
    t0 = time.time()
    out, _, _ = remote.run("date '+%s %z'", sudo=False)
    t1 = time.time()
    epoch, tz = out.decode().split()[:2]
    sign = -1 if tz[0] == "-" else 1
    case.info["clock_offset"] = round(int(epoch) - (t0 + t1) / 2)
    case.info["target_tz"] = sign * (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60)
    case.save()


def test_connection(case, remote, log):
    start = time.time()
    try:
        out, _, _ = remote.run("id; uname -a")
        log(out.decode(errors="replace").strip())
        if b"uid=0" not in out:
            raise RuntimeError("Connected, but sudo did not work with this password")
        clock(case, remote)
        log(f"Target clock differs from Kali by {case.info['clock_offset']} s")
    finally:
        remote.close()
        _window(case, start)


def baseline(case, remote, log):
    if any("/baseline/" in e["item"] for e in case.evidence()):
        raise RuntimeError("This case already has a baseline. Use a new Case ID to start again.")
    start = time.time()
    try:
        clock(case, remote)
        keep = {"listening.txt", "accounts.txt", "cron.txt", "setuid.txt", "file_hashes.txt",
                "log_sizes.txt"}
        _take(case, remote, "baseline", [i for i in VOLATILE + SYSTEM if i[0] in keep], log)
    finally:
        remote.close()
        _window(case, start)


def collect(case, remote, log):
    if any("/volatile/" in e["item"] for e in case.evidence()):
        raise RuntimeError("Evidence was already collected for this case. Use a new Case ID.")
    start = time.time()
    try:
        clock(case, remote)
        _take(case, remote, "volatile", VOLATILE, log)
        _take(case, remote, "system", SYSTEM, log)
        out, _, _ = remote.run(LOG_FIND)
        for path in out.decode(errors="replace").splitlines():
            _take(case, remote, "logs",
                  [(path.replace("/var/log/", "", 1).lstrip("/"), "cat " + shlex.quote(path))], log)
    finally:
        remote.close()
        _window(case, start)


class Capture:
    def __init__(self):
        self.proc = None

    @property
    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def start(self, case, iface, ip):
        if self.running:
            raise RuntimeError("Capture is already running")
        if not shutil.which("tcpdump"):
            raise RuntimeError("tcpdump is not installed - run ./setup.sh first")
        self.path = case.new_evidence_path("network/capture.pcap")
        self.cmd = ["tcpdump", "-i", iface or "any", "-n", "-U", "-s", "0", "-Z", "root",
                    "-w", self.path, "host", check_target(ip)]
        self.proc = subprocess.Popen(self.cmd, stderr=subprocess.PIPE)
        time.sleep(1.5)
        if self.proc.poll() is not None:
            err = self.proc.stderr.read().decode(errors="replace").strip()
            self.proc = None
            raise RuntimeError("tcpdump could not start: " + err)
        case.record("CAPTURE STARTED", os.path.basename(self.path), method=" ".join(self.cmd))

    def stop(self, case):
        if not self.proc:
            raise RuntimeError("No capture is running")
        if self.running:
            self.proc.send_signal(signal.SIGINT)
        _, err = self.proc.communicate(timeout=20)
        self.proc = None
        case.seal(self.path, "Kali capture interface", " ".join(self.cmd))
        return err.decode(errors="replace").strip()
