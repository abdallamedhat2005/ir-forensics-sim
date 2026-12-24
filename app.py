#!/usr/bin/env python3
"""CET332 Project 11 - Digital Forensics and Incident Investigation (GUI)."""
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from forensics import analyze, attack, collect, live, report
from forensics.case import Case
from warroom import WarRoom

HERE = os.path.dirname(os.path.abspath(__file__))
BG, CARD, LINE, INK, MUTED = "#eef1f5", "#ffffff", "#d7dde4", "#17212c", "#64727f"
SIDE, SIDE_HI, SIDE_TXT, ACC, OK = "#0e1a24", "#1c2e3d", "#b9c6d2", "#0f8a9c", "#2fa37a"
ACC2 = "#38d0dd"          # bright accent for the animated scan line and highlights
SANS, MONO = "DejaVu Sans", "DejaVu Sans Mono"
if os.name == "nt":
    SANS, MONO = "Segoe UI", "Consolas"

# key, button label, what to do now (shown on the Overview page)
STEPS = [
    ("test", "Test connection", "Fill in the case details above, then test the connection to the server."),
    ("baseline", "Take baseline", "Record the server while it is still clean. Do this before the exercise."),
    ("start", "Start capture", "Start recording network traffic between Kali and the server."),
    ("stop", "Stop capture", "Do the lab exercise now and note each step in Exercise. When you finish, stop the capture."),
    ("collect", "Collect evidence", "Copy the logs and system state from the server. Nothing on it is changed."),
    ("verify", "Verify integrity", "Check that every evidence file still matches its SHA-256 hash."),
    ("analyse", "Analyse", "Rebuild the timeline and look for signs of attack."),
    ("report", "Generate report", "Create the incident report as HTML and PDF."),
]


class App(tk.Tk):
    def __init__(self, root_dir=None):
        super().__init__()
        self.title("Incident Investigator")
        self.geometry("1220x780")
        self.minsize(1000, 660)
        self.configure(bg=BG)
        self.root_dir = root_dir or os.path.join(HERE, "cases")
        self.q, self.cap, self.busy, self.reports = queue.Queue(), collect.Capture(), False, []
        self.buttons, self.loaded = [], None
        self._anim_ids = set()                 # pending after() callbacks, cancelled on close
        self._stat_now = {}                    # current (animated) value of each stat tile
        self._pulse_t = 0.0
        self.styles()
        self.sidebar()
        self.main()
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.load_case()
        self.after(100, self.pump)
        self._scan_step()                      # the sweeping line in the sidebar header
        self._pulse_step()                     # the breathing status dot

    # ---- animation helpers --------------------------------------------
    def _after(self, ms, fn):
        """Schedule a callback and remember it so close() can cancel it cleanly."""
        ident = None

        def run():
            self._anim_ids.discard(ident)
            if self.winfo_exists():
                fn()
        ident = self.after(ms, run)
        self._anim_ids.add(ident)
        return ident

    @staticmethod
    def _mix(c1, c2, t):
        """Blend two #rrggbb colors; t in [0, 1]."""
        a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
        b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
        return "#%02x%02x%02x" % tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))

    def _scan_step(self):
        """Sweep the accent line across the header, faster while a job runs."""
        if hasattr(self, "head") and self.head.winfo_exists():
            self._scan_x += 9 if self.busy else 4
            if self._scan_x > 286:
                self._scan_x = -40
            self.head.coords(self._scan, self._scan_x, 102, self._scan_x + 34, 102)
        self._after(40, self._scan_step)

    def _pulse_step(self):
        """A breathing status dot: lively while busy or capturing, calm when idle."""
        import math
        self._pulse_t += 0.16
        if hasattr(self, "dot") and self.dot.winfo_exists():
            if self.busy:
                self.dot.configure(fg=self._mix(ACC, ACC2, 0.5 + 0.5 * math.sin(self._pulse_t)))
            elif self.cap.running:
                self.dot.configure(fg=self._mix(SIDE, report.COLORS["High"],
                                                0.4 + 0.6 * abs(math.sin(self._pulse_t * 0.6))))
        self._after(60, self._pulse_step)

    def _animate_stat(self, name, target):
        """Count a stat tile up (or down) to its new value smoothly."""
        if not isinstance(target, int):
            self._stat_now[name] = target
            self.stats[name].configure(text=target)
            return
        cur = self._stat_now.get(name, 0)
        cur = 0 if not isinstance(cur, int) else cur
        step = 1 if target >= cur else -1

        def tick():
            c = self._stat_now.get(name, cur)
            if not isinstance(c, int):
                c = 0
            if c != target:
                c += step
                self._stat_now[name] = c
                if self.stats[name].winfo_exists():
                    self.stats[name].configure(text=c)
                self._after(55, tick)
        self._stat_now[name] = cur
        tick()

    def _start_busy(self):
        if hasattr(self, "prog"):
            self.prog.pack(side="right", padx=(8, 0))
            self.prog.start(12)

    def _stop_busy(self):
        if hasattr(self, "prog"):
            self.prog.stop()
            self.prog.pack_forget()

    # ---- layout --------------------------------------------------------
    def styles(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure(".", background=BG, foreground=INK, font=(SANS, 10))
        st.configure("Card.TFrame", background=CARD)
        st.configure("Card.TLabel", background=CARD)
        st.configure("Muted.TLabel", background=CARD, foreground=MUTED, font=(SANS, 9))
        st.configure("TEntry", fieldbackground="#ffffff", bordercolor=LINE, lightcolor="#ffffff",
                     darkcolor="#ffffff", padding=6)
        st.map("TEntry", bordercolor=[("focus", ACC)], lightcolor=[("focus", ACC)])
        st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=0)
        st.configure("TNotebook.Tab", background=BG, foreground=MUTED, borderwidth=0, padding=(14, 9),
                     lightcolor=BG, bordercolor=BG)
        st.map("TNotebook.Tab", background=[("selected", CARD), ("active", "#e8edf1")],
               foreground=[("selected", INK)], lightcolor=[("selected", CARD)], padding=[("selected", (14, 9))])
        st.configure("Treeview", rowheight=30, background=CARD, fieldbackground=CARD, borderwidth=0)
        st.configure("Treeview.Heading", background="#e9eef2", foreground=MUTED, relief="flat",
                     font=(SANS, 9, "bold"), padding=(8, 7))
        st.map("Treeview.Heading", background=[("active", "#e9eef2")])
        st.map("Treeview", background=[("selected", "#d9ecef")], foreground=[("selected", INK)])
        st.configure("Vertical.TScrollbar", background="#c9d2da", troughcolor=CARD, bordercolor=CARD,
                     arrowcolor=MUTED, lightcolor="#c9d2da", darkcolor="#c9d2da")
        st.configure("Busy.Horizontal.TProgressbar", troughcolor=BG, bordercolor=BG,
                     background=ACC, lightcolor=ACC, darkcolor=ACC, thickness=6)
        st.configure("Accent.TCombobox", padding=6)

    def sidebar(self):
        s = tk.Frame(self, bg=SIDE, width=256)
        s.pack(side="left", fill="y")
        s.pack_propagate(False)
        # Animated header: a shield motif with a sweeping "scan" line (security theme).
        self.head = tk.Canvas(s, width=256, height=104, bg=SIDE, highlightthickness=0, bd=0)
        self.head.pack(fill="x")
        self.head.create_text(20, 34, anchor="w", text="Incident", fill="#ffffff",
                              font=(SANS, 17, "bold"))
        self.head.create_text(20, 58, anchor="w", text="Investigator", fill=ACC2,
                              font=(SANS, 17, "bold"))
        self.head.create_text(21, 84, anchor="w", text="CET332  \u2022  PROJECT 11", fill="#6b7d8c",
                              font=(SANS, 8, "bold"))
        self.head.create_line(0, 103, 256, 103, fill="#24384a")
        self._scan = self.head.create_line(-30, 102, 10, 102, fill=ACC2, width=2)  # the sweeping line
        self._scan_x = -30
        self.rows = {}
        for n, (key, label, _) in enumerate(STEPS, 1):
            row = tk.Frame(s, bg=SIDE)
            row.pack(fill="x", padx=10, pady=1)
            mark = tk.Label(row, text=str(n), width=3, bg=SIDE, fg="#8fa0b0", font=(SANS, 10, "bold"))
            mark.pack(side="left", padx=(4, 0))
            b = self.button(row, label, getattr(self, "do_" + key), SIDE, SIDE_TXT)
            b.pack(side="left", fill="x", expand=True)
            self.rows[key] = (row, mark, b)
        tk.Frame(s, bg="#2b3c4c", height=1).pack(fill="x", padx=18, pady=12)
        self.button(s, "Finish steps 4 to 8", self.do_all, ACC, "#ffffff").pack(fill="x", padx=16, pady=(0, 6))
        self.button(s, "Open report", self.open_report, SIDE_HI, "#ffffff").pack(fill="x", padx=16)
        self.button(s, "Run self-tests", self.do_tests, SIDE, "#8fa0b0").pack(side="bottom", fill="x", padx=16, pady=(0, 12))

    def button(self, parent, text, fn, bg, fg):
        b = tk.Button(parent, text=text, command=fn, bg=bg, fg=fg, activebackground=SIDE_HI if bg != ACC else "#16697a",
                      activeforeground="#ffffff", disabledforeground="#6d7e8e", relief="flat", bd=0, anchor="w",
                      highlightthickness=1, highlightbackground=bg, highlightcolor="#8fd0db",
                      padx=10, pady=7, font=(SANS, 10), cursor="hand2")
        self.buttons.append(b)
        return b

    def card(self, parent, **pack):
        outer = tk.Frame(parent, bg=LINE)
        outer.pack(**pack)
        inner = ttk.Frame(outer, style="Card.TFrame", padding=14)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        return inner

    def main(self):
        m = tk.Frame(self, bg=BG)
        m.pack(side="left", fill="both", expand=True, padx=20, pady=16)
        form = self.card(m, fill="x")
        self.v = {}
        fields = [("case", "Case ID", "IR-2026-001"), ("investigator", "Investigator", ""),
                  ("target", "Server IP", ""), ("user", "SSH user", "msfadmin"),
                  ("password", "SSH password", ""), ("iface", "Capture interface", "any")]
        for n, (key, label, default) in enumerate(fields):
            r, c = divmod(n, 3)
            gap = (0, 14 if c < 2 else 0)
            ttk.Label(form, text=label, style="Muted.TLabel").grid(row=r * 2, column=c, sticky="w", padx=gap)
            self.v[key] = tk.StringVar(value=default)
            en = ttk.Entry(form, textvariable=self.v[key], show="\u2022" if key == "password" else "", font=(SANS, 10))
            en.grid(row=r * 2 + 1, column=c, sticky="ew", padx=gap, pady=(3, 10 if r == 0 else 0))
            form.columnconfigure(c, weight=1, uniform="f")
            if key == "case":
                en.bind("<FocusOut>", lambda _: self.load_case())
                en.bind("<Return>", lambda _: self.load_case())
        bar = tk.Frame(m, bg=BG)
        bar.pack(side="bottom", fill="x", pady=(10, 0))
        self.dot = tk.Label(bar, text="\u25cf", bg=BG, fg=OK, font=(SANS, 11))
        self.dot.pack(side="left")
        self.status = tk.Label(bar, text="Ready", bg=BG, fg=MUTED, font=(SANS, 9))
        self.status.pack(side="left", padx=6)
        self.prog = ttk.Progressbar(bar, mode="indeterminate", length=140,
                                    style="Busy.Horizontal.TProgressbar")
        self.tabs = ttk.Notebook(m)
        self.tabs.pack(fill="both", expand=True, pady=(14, 0))
        self.overview_tab()
        self.exercise_tab()
        self.attacks_tab()
        self.trees = {
            "findings": self.tree("Findings", [("ID", 60), ("Severity", 90), ("Finding", 290), ("Detail", 420)]),
            "events": self.tree("Timeline", [("Time (UTC)", 160), ("Type", 130), ("Event", 400), ("Source", 180)]),
            "iocs": self.tree("Indicators", [("Type", 120), ("Value", 430), ("Reason", 260)]),
            "custody": self.tree("Custody", [("#", 45), ("Time", 175), ("Action", 140), ("Item", 250),
                                             ("SHA-256", 300)])}
        for sev, col in report.COLORS.items():
            self.trees["findings"].tag_configure(sev, foreground=col)
        self.bonus_tab()
        self.activity = ttk.Frame(self.tabs, style="Card.TFrame")
        self.tabs.add(self.activity, text="Activity")
        self.log_box = tk.Text(self.activity, bg=CARD, fg=INK, relief="flat", bd=0, wrap="word", font=(MONO, 10),
                               state="disabled", padx=16, pady=14, spacing1=2)
        sb = ttk.Scrollbar(self.activity, command=self.log_box.yview)
        self.log_box.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.log_box.pack(fill="both", expand=True)
        self.log_box.tag_configure("head", font=(MONO, 10, "bold"), foreground=ACC, spacing1=10)
        self.log_box.tag_configure("error", foreground=report.COLORS["Critical"])

    def overview_tab(self):
        f = ttk.Frame(self.tabs, style="Card.TFrame", padding=22)
        self.tabs.add(f, text="Overview")
        self.next_title = ttk.Label(f, style="Card.TLabel", font=(SANS, 16, "bold"))
        self.next_title.pack(anchor="w")
        self.next_text = ttk.Label(f, style="Card.TLabel", foreground=MUTED, font=(SANS, 11))
        self.next_text.pack(anchor="w", pady=(6, 14))
        self.next_btn = tk.Button(f, bg=ACC, fg="#ffffff", activebackground="#16697a", activeforeground="#ffffff",
                                  disabledforeground="#cfe3e7", relief="flat", bd=0, padx=20, pady=9,
                                  font=(SANS, 10, "bold"), cursor="hand2")
        self.next_btn.pack(anchor="w")
        self.buttons.append(self.next_btn)
        tk.Frame(f, bg=LINE, height=1).pack(fill="x", pady=22)
        grid = ttk.Frame(f, style="Card.TFrame")
        grid.pack(fill="x")
        self.stats = {}
        for c, name in enumerate(("Severity", "Findings", "Indicators", "Evidence files")):
            grid.columnconfigure(c, weight=1, uniform="s")
            ttk.Label(grid, text=name, style="Muted.TLabel").grid(row=0, column=c, sticky="w")
            self.stats[name] = ttk.Label(grid, text="-", style="Card.TLabel", font=(SANS, 20, "bold"))
            self.stats[name].grid(row=1, column=c, sticky="w", pady=(2, 0))
        ttk.Label(f, text="Root cause", style="Card.TLabel", font=(SANS, 11, "bold")).pack(anchor="w", pady=(24, 4))
        self.cause = ttk.Label(f, style="Card.TLabel", justify="left")
        self.cause.pack(anchor="w", fill="x")
        f.bind("<Configure>", lambda e: [w.configure(wraplength=max(200, e.width - 50))
                                         for w in (self.cause, self.next_text)])

    def exercise_tab(self):
        f = ttk.Frame(self.tabs, style="Card.TFrame", padding=18)
        self.tabs.add(f, text="Exercise")
        ttk.Label(f, text="Exercise step", style="Card.TLabel", font=(SANS, 10, "bold")).pack(anchor="w")
        ttk.Label(f, text="Write each step as you do it. Its time is saved for the timeline.",
                  style="Muted.TLabel").pack(anchor="w")
        row = ttk.Frame(f, style="Card.TFrame")
        row.pack(fill="x", pady=(6, 16))
        self.step_var = tk.StringVar()
        en = ttk.Entry(row, textvariable=self.step_var, font=(SANS, 10))
        en.pack(side="left", fill="x", expand=True)
        en.bind("<Return>", lambda _: self.add_step())
        self.small(row, "Add step", self.add_step).pack(side="left", padx=(10, 0))
        self.small(f, "Save text", self.save_text).pack(side="bottom", anchor="e")
        self.desc = self.area(f, "Incident description (in English)")
        self.notes = self.area(f, "Investigator's notes (in English)")

    def attacks_tab(self):
        f = ttk.Frame(self.tabs, style="Card.TFrame", padding=18)
        self.tabs.add(f, text="Attacks (lab)")
        ttk.Label(f, text="Attack simulation", style="Card.TLabel",
                  font=(SANS, 14, "bold")).pack(anchor="w")
        ttk.Label(f, text="For the isolated Metasploitable lab only. Fill the Server IP and SSH fields above, "
                  "start the capture (step 3), then run an attack here - it leaves the traces the "
                  "investigation finds. The target must be a private lab address.",
                  style="Card.TLabel", foreground=MUTED, wraplength=640,
                  justify="left").pack(anchor="w", pady=(6, 14))
        row = ttk.Frame(f, style="Card.TFrame")
        row.pack(fill="x")
        self.attack_var = tk.StringVar(value=attack.MENU[0][1])
        self.attack_keys = {lbl: key for key, lbl in attack.MENU}
        box = ttk.Combobox(row, textvariable=self.attack_var, state="readonly",
                           values=[lbl for _, lbl in attack.MENU], font=(SANS, 10))
        box.pack(side="left", fill="x", expand=True)
        self.small(row, "Run attack", self.do_attack).pack(side="left", padx=(10, 0))
        self.small(f, "Run all attacks", self.do_attack_all).pack(anchor="w", pady=(14, 0))
        ttk.Label(f, text="Order used by \u201cRun all\u201d: port scan, web scan, vsftpd backdoor, SSH brute force, "
                  "backdoor account, SUID shell, cron job, listener. Watch the Activity tab for the output.",
                  style="Muted.TLabel", wraplength=640, justify="left").pack(anchor="w", pady=(16, 0))

    def _attack_job(self, key, case):
        if key == "scan":
            attack.port_scan(case.info["target"], self.log)
        elif key == "webscan":
            attack.web_scan(case.info["target"], self.log)
        elif key == "vsftpd":
            attack.vsftpd_backdoor(case.info["target"], self.log)
        elif key == "brute":
            attack.brute_force(case.info["target"], os.path.join(case.dir, "known_hosts"), self.log)
        else:
            remote = self.remote(case)
            try:
                attack.persist(key, remote, self.log)
            finally:
                remote.close()

    def do_attack(self):
        key = self.attack_keys.get(self.attack_var.get())
        if key:
            self.job("Attack: " + attack.label(key), lambda c: self._attack_job(key, c))

    def do_attack_all(self):
        def go(c):
            attack.port_scan(c.info["target"], self.log)
            attack.web_scan(c.info["target"], self.log)
            attack.vsftpd_backdoor(c.info["target"], self.log)
            attack.brute_force(c.info["target"], os.path.join(c.dir, "known_hosts"), self.log)
            remote = self.remote(c)
            try:
                for k in attack.PERSIST_KEYS:
                    attack.persist(k, remote, self.log)
            finally:
                remote.close()
        self.job("Run all attacks", go)

    def bonus_tab(self):
        f = ttk.Frame(self.tabs, style="Card.TFrame", padding=22)
        self.tabs.add(f, text="Bonus")
        for title, text, label, fn in [
                ("Live war room", "Watch the attack being detected while it happens. Start the capture (step 3), "
                 "open this window, then do the lab exercise.", "Open live war room", self.open_live),
                ("Incident replay", "Play the finished investigation back like a video. Select any event to see the "
                 "log line behind it and the hash of its file. Needs step 7.", "Open replay", self.open_replay)]:
            ttk.Label(f, text=title, style="Card.TLabel", font=(SANS, 14, "bold")).pack(anchor="w")
            ttk.Label(f, text=text, style="Card.TLabel", foreground=MUTED, wraplength=640,
                      justify="left").pack(anchor="w", pady=(6, 12))
            self.small(f, label, fn).pack(anchor="w", pady=(0, 30))

    def known_ports(self, case):
        a = analyze.Analysis(case)
        ports = a.listening("baseline/listening.txt")
        return set(ports) if ports else None

    def open_live(self):
        if not self.cap.running:
            messagebox.showinfo("Capture is not running", "Start the capture first (step 3), then open the war room.")
            return
        case = Case(self.root_dir, self.cap_case)
        self.room = WarRoom(self, case, self.known_ports(case), SANS, capture=self.cap, path=self.cap.path)

    def open_replay(self):
        case = self.existing_case()
        a = case.read_json("analysis.json") if case else None
        if not a or not live.storyline(a):
            messagebox.showinfo("Nothing to replay yet", "Collect the evidence and run the analysis (step 7) first.")
            return
        self.room = WarRoom(self, case, self.known_ports(case), SANS, analysis=a)

    def small(self, parent, text, fn):
        return tk.Button(parent, text=text, command=fn, bg="#e4f0f2", fg="#12596a", activebackground="#d0e5e9",
                         activeforeground="#12596a", relief="flat", bd=0, padx=16, pady=7, font=(SANS, 10),
                         cursor="hand2")

    def area(self, parent, label):
        ttk.Label(parent, text=label, style="Card.TLabel", font=(SANS, 10, "bold")).pack(anchor="w")
        t = tk.Text(parent, height=4, bg=CARD, fg=INK, relief="flat", bd=0, highlightthickness=1,
                    highlightbackground=LINE, highlightcolor=ACC, wrap="word", font=(SANS, 10), padx=8, pady=6)
        t.pack(fill="both", expand=True, pady=(5, 14))
        return t

    def tree(self, title, cols):
        """A table with the full text of the selected row underneath."""
        f = ttk.Frame(self.tabs, style="Card.TFrame")
        self.tabs.add(f, text=title)
        info = tk.Text(f, height=5, bg="#f8fafb", fg=INK, relief="flat", bd=0, wrap="word", font=(SANS, 10),
                       padx=14, pady=10, state="disabled")
        info.pack(side="bottom", fill="x")
        tk.Frame(f, bg=LINE, height=1).pack(side="bottom", fill="x")
        t = ttk.Treeview(f, columns=[c for c, _ in cols], show="headings", selectmode="browse")
        for c, w in cols:
            t.heading(c, text=c, anchor="w")
            t.column(c, width=w, minwidth=40, stretch=w > 200)
        bar = ttk.Scrollbar(f, command=t.yview)
        t.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        t.pack(fill="both", expand=True)

        def show(_=None):
            vals = t.item(t.selection()[0], "values") if t.selection() else []
            info.configure(state="normal")
            info.delete("1.0", "end")
            info.insert("1.0", "\n".join(f"{c}: {v}" for (c, _w), v in zip(cols, vals) if v)
                        or "Select a row to read it in full.")
            info.configure(state="disabled")
        t.bind("<<TreeviewSelect>>", show)
        show()
        return t

    # ---- progress ------------------------------------------------------
    def existing_case(self):
        """The case named in the form, without creating a folder for it."""
        cid = self.v["case"].get().strip()
        if not cid or not os.path.exists(os.path.join(self.root_dir, cid, "case.json")):
            return None
        try:
            return Case(self.root_dir, cid)
        except ValueError:
            return None

    def load_case(self):
        """Bring back the saved details of a case that was opened before."""
        cid = self.v["case"].get().strip()
        if self.busy or cid == self.loaded:
            return
        switched, self.loaded = self.loaded is not None, cid
        case = self.existing_case()
        info = case.info if case else {}
        for k in ("investigator", "target", "iface"):
            if info.get(k):
                self.v[k].set(info[k])
        for box, k in ((self.desc, "description"), (self.notes, "notes")):
            if switched or info.get(k):
                box.delete("1.0", "end")
                box.insert("1.0", info.get(k, ""))
        self.refresh()

    def done_steps(self, case):
        if not case:
            return set()
        log = case.custody()
        acts, items = {e["action"] for e in log}, [e["item"] for e in case.evidence()]
        has = lambda part: any(f"/{part}/" in i for i in items)
        tests = {"test": "target_tz" in case.info, "baseline": has("baseline"),
                 "start": "CAPTURE STARTED" in acts or has("network"), "stop": has("network"),
                 "collect": has("volatile"), "verify": "VERIFIED" in acts, "analyse": "ANALYSED" in acts,
                 "report": "REPORT" in acts}
        return {k for k, v in tests.items() if v}

    def show_progress(self, case, a):
        done = self.done_steps(case)
        nxt = next((s for s in STEPS if s[0] not in done), None)
        for n, (key, _, _) in enumerate(STEPS, 1):
            row, mark, b = self.rows[key]
            bg = SIDE_HI if nxt and key == nxt[0] else SIDE
            row.configure(bg=bg)
            mark.configure(bg=bg, text="\u2713" if key in done else str(n),
                           fg=OK if key in done else "#ffffff" if bg == SIDE_HI else "#8fa0b0")
            b.configure(bg=bg, highlightbackground=bg, fg="#ffffff" if bg == SIDE_HI else SIDE_TXT)
        if nxt:
            self.next_title.configure(text=f"Next: {nxt[1].lower()}")
            self.next_text.configure(text=nxt[2])
            self.next_btn.configure(text=nxt[1], command=getattr(self, "do_" + nxt[0]))
        else:
            self.next_title.configure(text="Investigation complete")
            self.next_text.configure(text="Check each finding against its source, then submit the report.")
            self.next_btn.configure(text="Open report", command=self.open_report)
        self.stats["Severity"].configure(text=(a.get("severity", "-") if a.get("findings") else "-"),
                                         foreground=report.COLORS[a["severity"]] if a.get("findings") else INK)
        self._animate_stat("Findings", len(a["findings"]) if a else "-")
        self._animate_stat("Indicators", len(a["iocs"]) if a else "-")
        self._animate_stat("Evidence files", len(case.evidence()) if case else "-")
        self.cause.configure(text=a.get("root_cause", "Available after the analysis."))

    # ---- plumbing ------------------------------------------------------
    def log(self, text):
        self.q.put(("log", text))

    def pump(self):
        while not self.q.empty():
            kind, val = self.q.get()
            if kind == "log":
                self.log_box.configure(state="normal")
                tag = "head" if val.startswith("== ") else "error" if val.startswith("ERROR") else ""
                self.log_box.insert("end", val.replace("== ", "", 1) + "\n", tag)
                self.log_box.see("end")
                self.log_box.configure(state="disabled")
            else:
                self.busy = False
                self._stop_busy()
                for b in self.buttons:
                    b.configure(state="normal")
                failed = "failed" in val
                self.status.configure(text=val)
                if not (self.busy or self.cap.running):
                    self.dot.configure(fg=report.COLORS["Critical"] if failed else OK)
                if self.cap.running:
                    self.status.configure(text=val + ". Capture is running.")
                self.refresh()
                if self.job_name in ("Analyse", "Full investigation", "Report") and not failed:
                    self.tabs.select(0)
        self.after(100, self.pump)

    def get_case(self):
        g = {k: v.get().strip() for k, v in self.v.items()}
        self.password = self.v["password"].get()     # kept in memory only, never written to disk
        target = collect.check_target(g["target"]) if g["target"] else ""
        case = Case(self.root_dir, g["case"])
        if target and case.info.get("target", target) != target:
            raise ValueError(f"This case belongs to {case.info['target']}. Use a new Case ID for another target.")
        text = {"description": self.desc.get("1.0", "end").strip(), "notes": self.notes.get("1.0", "end").strip()}
        case.info.update({k: v for k, v in {**text, "target": target, "iface": g["iface"],
                                            "investigator": g["investigator"]}.items() if v})
        case.save()
        return case

    def remote(self, case):
        if not case.info.get("target"):
            raise ValueError("Enter the target IP first")
        return collect.Remote(case.info["target"], self.v_user, self.password, os.path.join(case.dir, "known_hosts"))

    def job(self, name, fn):
        if self.busy:
            return
        try:
            case = self.get_case()
            self.v_user = self.v["user"].get().strip()
        except (ValueError, OSError) as e:
            messagebox.showerror("Check the fields", str(e))
            return
        self.busy = True
        for b in self.buttons:
            b.configure(state="disabled")
        self.status.configure(text=name + "\u2026")
        self._start_busy()
        self.job_name = name
        self.loaded = case.id
        self.tabs.select(self.activity)
        self.log(f"== {name}")

        def work():
            try:
                fn(case)
                self.q.put(("done", name + ": done"))
            except Exception as e:          # shown to the user instead of killing the thread silently
                self.log(f"ERROR: {e}")
                self.q.put(("done", f"{name}: failed. See Activity."))
        threading.Thread(target=work, daemon=True).start()

    def refresh(self):
        case = self.existing_case()
        a = case.read_json("analysis.json", {}) if case else {}
        self.show_progress(case, a)
        rows = {"findings": [(f["id"], f["severity"], f["title"], f["detail"]) for f in a.get("findings", [])],
                "events": [(analyze.fmt(e["time"]), e["kind"], e["text"], e["ref"]) for e in a.get("events", [])[:5000]],
                "iocs": [(i["type"], i["value"], i["why"]) for i in a.get("iocs", [])],
                "custody": [(c["seq"], c["time"], c["action"], c["item"], c["sha256"]) for c in (case.custody() if case else [])]}
        for k, t in self.trees.items():
            t.delete(*t.get_children())
            for r in rows[k]:
                t.insert("", "end", values=r, tags=(r[1],) if k == "findings" else ())

    # ---- actions -------------------------------------------------------
    def do_test(self):
        self.job("Test connection", lambda c: collect.test_connection(c, self.remote(c), self.log))

    def do_baseline(self):
        self.job("Baseline", lambda c: collect.baseline(c, self.remote(c), self.log))

    def do_start(self):
        def go(c):
            if not c.info.get("target"):
                raise ValueError("Enter the target IP first")
            self.cap.start(c, c.info.get("iface"), c.info["target"])
            self.cap_case = c.id
            self.log("Capturing. Do the lab exercise now and write each step in Exercise.")
        self.job("Start capture", go)

    def stop(self, case):
        if case.id != getattr(self, "cap_case", case.id):
            raise ValueError(f"The capture belongs to case {self.cap_case}")
        self.log(self.cap.stop(case))

    def do_stop(self):
        self.job("Stop capture", self.stop)

    def do_collect(self):
        self.job("Collect evidence", lambda c: collect.collect(c, self.remote(c), self.log))

    def verify(self, case):
        bad = case.verify()
        case.record("VERIFIED" if not bad else "VERIFICATION FAILED", method="; ".join(bad))
        self.log("\n".join(bad) if bad else f"All {len(case.evidence())} evidence files match their SHA-256.")
        if bad:
            raise RuntimeError("Evidence integrity check failed")

    def do_verify(self):
        self.job("Verify integrity", self.verify)

    def analyse(self, case):
        r = analyze.Analysis(case).run()
        self.log(f"{len(r['findings'])} findings, {len(r['events'])} timeline events, {len(r['iocs'])} indicators")
        self.log(r["root_cause"])

    def do_analyse(self):
        self.job("Analyse", self.analyse)

    def make_report(self, case):
        self.reports = report.generate(case, self.log)
        for p in self.reports:
            self.log("Saved " + p)

    def do_report(self):
        self.job("Report", self.make_report)

    def do_all(self):
        def go(c):
            if self.cap.proc:
                self.stop(c)
            if not any("/volatile/" in e["item"] for e in c.evidence()):
                collect.collect(c, self.remote(c), self.log)
            self.verify(c)
            self.analyse(c)
            self.make_report(c)
        self.job("Full investigation", go)

    def do_tests(self):
        def go(_):
            p = subprocess.run([sys.executable, "-m", "unittest", "-v", "tests.test_all"], cwd=HERE,
                               capture_output=True, text=True, timeout=300)
            self.log(p.stderr.strip())
            if p.returncode:
                raise RuntimeError("Some tests failed")
        self.job("Self-tests", go)

    def add_step(self):
        if not self.step_var.get().strip():
            return
        try:
            self.get_case().step(self.step_var.get().strip())
        except (ValueError, OSError) as e:
            messagebox.showerror("Check the fields", str(e))
            return
        self.log("Step noted: " + self.step_var.get().strip())
        self.step_var.set("")
        self.status.configure(text="Step saved")

    def save_text(self):
        try:
            self.get_case()
            self.status.configure(text="Text saved")
        except (ValueError, OSError) as e:
            messagebox.showerror("Check the fields", str(e))

    def open_report(self):
        d = os.path.join(self.root_dir, self.v["case"].get().strip())
        found = [os.path.join(d, f"Incident_Report_{self.v['case'].get().strip()}{x}") for x in (".pdf", ".html")]
        path = next((p for p in found if os.path.exists(p)), None)
        if not path:
            messagebox.showinfo("No report yet", "Use 'Generate report' first.")
            return
        if os.name == "nt":
            os.startfile(path)
            return
        cmd = ["xdg-open", path]
        if os.geteuid() == 0 and os.environ.get("SUDO_USER"):   # do not run a browser as root
            subprocess.run(["chown", "-R", os.environ["SUDO_USER"], self.root_dir])
            cmd = ["sudo", "-u", os.environ["SUDO_USER"], "env", f"DISPLAY={os.environ.get('DISPLAY', ':0')}", *cmd]
        subprocess.Popen(cmd)

    def close(self):
        if self.busy and not messagebox.askyesno("Still working", "A step is running. Close anyway?"):
            return
        if self.cap.running:
            if not messagebox.askyesno("Capture running", "Stop the capture, save it and close?"):
                return
            self.cap.stop(Case(self.root_dir, self.cap_case))
        for ident in list(self._anim_ids):
            try:
                self.after_cancel(ident)
            except Exception:
                pass
        self.destroy()


if __name__ == "__main__":
    App().mainloop()
