"""Bonus window: live war room during the capture, and replay of the finished investigation."""
import time
import tkinter as tk

from forensics import live, pcap
from forensics.analyze import SEVERITY, fmt

BG, PANEL, LINE, TXT, MUTED, CYAN = "#0b131b", "#111d28", "#22364a", "#dfe8ef", "#8296a8", "#3fb6c9"
SEV = {"Info": "#4fa884", "Low": "#5b9bd5", "Medium": "#e0b040", "High": "#ef8438", "Critical": "#ef4d4d"}
NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 111: "rpc", 139: "smb", 445: "smb",
         512: "exec", 513: "login", 514: "shell", 1099: "rmi", 1524: "shell", 2049: "nfs", 2121: "ftp", 3306: "mysql",
         3632: "distcc", 5432: "pgsql", 5900: "vnc", 6000: "x11", 6667: "irc", 8009: "ajp", 8180: "tomcat"}


class WarRoom(tk.Toplevel):
    def __init__(self, master, case, known, sans, capture=None, path=None, analysis=None):
        super().__init__(master, bg=BG)
        self.case, self.sans, self.capture = case, sans, capture
        self.target = case.info.get("target", "")
        self.live = capture is not None
        self.title(("Live war room - " if self.live else "Incident replay - ") + case.id)
        self.geometry("1240x760")
        self.minsize(1000, 640)
        self.ports = sorted(known or [])[:20]
        self.extra, self.flash, self.dots, self.items = [], {}, [], []
        self.level, self.pulse, self.client = 0, 0, ""
        self.packets, self.rate, self.banner = 0, [0] * 60, None
        self.second, self.last = int(time.time()), time.time()
        if self.live:
            self.follow, self.detect = pcap.Follower(path), live.Detector(self.target, known)
        else:
            self.frames = live.storyline(analysis)
            self.length = self.frames[-1]["pos"] + 1.5
            self.pos, self.shown, self.playing, self.speed = 0.0, 0, True, 1
        self.build()
        self.bind("<F11>", lambda _: self.full(not self.attributes("-fullscreen")))
        self.bind("<Escape>", lambda _: self.full(False))
        if not self.live:
            self.bind("<space>", lambda _: self.toggle())
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.tick()

    # ---- layout --------------------------------------------------------
    def build(self):
        top = tk.Frame(self, bg=BG)
        top.pack(fill="x", padx=22, pady=(16, 8))
        tk.Label(top, text="Live war room" if self.live else "Incident replay", bg=BG, fg=TXT,
                 font=(self.sans, 18, "bold")).pack(side="left")
        self.state_label = tk.Label(top, bg=BG, fg=MUTED, font=(self.sans, 10))
        self.state_label.pack(side="left", padx=16, pady=(6, 0))
        self.btn(top, "Full screen (F11)", lambda: self.full(not self.attributes("-fullscreen"))).pack(side="right")
        self.gauge = tk.Canvas(top, bg=BG, width=250, height=36, highlightthickness=0)
        self.gauge.pack(side="right", padx=16)
        bottom = tk.Frame(self, bg=PANEL)
        bottom.pack(side="bottom", fill="x", padx=22, pady=(8, 18))
        if not self.live:
            ctl = tk.Frame(bottom, bg=PANEL)
            ctl.pack(fill="x", padx=12, pady=(10, 0))
            self.play = self.btn(ctl, "Pause", self.toggle)
            self.play.configure(width=8)
            self.play.pack(side="left")
            self.btn(ctl, "Restart", lambda: self.seek(0, True)).pack(side="left", padx=8)
            self.speed_btn = self.btn(ctl, "Speed 1x", self.faster)
            self.speed_btn.pack(side="left")
            self.when = tk.Label(ctl, bg=PANEL, fg=TXT, font=(self.sans, 11, "bold"))
            self.when.pack(side="right")
        self.bar = tk.Canvas(bottom, bg=PANEL, height=74 if self.live else 52, highlightthickness=0)
        self.bar.pack(fill="x", padx=12, pady=8)
        if not self.live:
            for ev in ("<Button-1>", "<B1-Motion>"):
                self.bar.bind(ev, self.scrub)
        side = tk.Frame(self, bg=PANEL, width=390)
        side.pack(side="right", fill="y", padx=(0, 22))
        side.pack_propagate(False)
        tk.Label(side, text="Alerts" if self.live else "Events", bg=PANEL, fg=TXT,
                 font=(self.sans, 12, "bold")).pack(anchor="w", padx=14, pady=(12, 6))
        self.info = tk.Text(side, bg="#0e1822", fg=TXT, relief="flat", bd=0, height=13, wrap="word", state="disabled",
                            font=(self.sans, 9), padx=14, pady=10, highlightthickness=0)
        self.info.pack(side="bottom", fill="x")
        self.info.tag_configure("b", font=(self.sans, 10, "bold"))
        self.info.tag_configure("m", foreground=MUTED)
        self.list = tk.Listbox(side, bg=PANEL, fg=TXT, relief="flat", bd=0, highlightthickness=0, activestyle="none",
                               selectbackground="#1f3a4c", selectforeground="#ffffff", font=(self.sans, 10),
                               exportselection=False)
        self.list.pack(fill="both", expand=True, padx=8)
        self.list.bind("<<ListboxSelect>>", self.select)
        self.tell([("Waiting for the first alert.\n" if self.live else "Select an event to see its evidence.\n", "m")])
        self.cv = tk.Canvas(self, bg=BG, highlightthickness=0)
        self.cv.pack(fill="both", expand=True, padx=(22, 14))

    def btn(self, parent, text, fn):
        return tk.Button(parent, text=text, command=fn, bg="#1b2d3d", fg=TXT, activebackground="#274258",
                         activeforeground="#ffffff", relief="flat", bd=0, padx=12, pady=6, font=(self.sans, 10),
                         highlightthickness=0, takefocus=0, cursor="hand2")

    def full(self, on):
        self.attributes("-fullscreen", on)

    def close(self):
        if self.live:
            self.follow.close()
        self.destroy()

    def tell(self, parts):
        self.info.configure(state="normal")
        self.info.delete("1.0", "end")
        for text, tag in parts:
            self.info.insert("end", text, tag)
        self.info.configure(state="disabled")

    # ---- shared scene --------------------------------------------------
    def show_port(self, port):
        if port and port not in self.ports and port not in self.extra:
            self.extra = (self.extra + [port])[-4:]

    def shoot(self, port, color, outbound=False):
        if len(self.dots) < 90:
            self.dots.append([time.time(), port, color, outbound])

    def raise_level(self, sev, text):
        self.level = max(self.level, SEVERITY.index(sev))
        self.pulse, self.banner = time.time(), (time.time(), sev, text)

    def add_item(self, item, text, sev):
        self.items.append(item)
        self.list.insert("end", text)
        self.list.itemconfigure("end", foreground=SEV[sev] if sev else TXT)
        self.list.see("end")

    def draw(self):
        c, now = self.cv, time.time()
        w, h = c.winfo_width(), c.winfo_height()
        c.delete("all")
        for x in range(0, w, 44):
            c.create_line(x, 0, x, h, fill="#0f1a24")
        for y in range(0, h, 44):
            c.create_line(0, y, w, y, fill="#0f1a24")
        cy, bw = h * .54, min(270, w * .38)
        kx = max(74, w * .13)
        sx = w - bw - 8
        ports = self.ports + self.extra
        rows = max(1, -(-len(ports) // 3))
        bh = min(h * .8, 78 + rows * 34)
        top = cy - bh / 2
        where = {}
        for i, p in enumerate(ports):
            where[p] = (sx + 14 + (i % 3) * (bw - 24) / 3, top + 66 + (i // 3) * 34)
        color = SEV[SEVERITY[self.level]]
        hot = now - self.pulse < 1.2
        c.create_line(kx + 62, cy, sx, cy, fill=LINE, width=2)
        c.create_rectangle(kx - 62, cy - 46, kx + 62, cy + 46, fill=PANEL, outline=CYAN, width=2)
        c.create_text(kx, cy - 12, text="Kali Linux", fill=TXT, font=(self.sans, 12, "bold"))
        c.create_text(kx, cy + 13, text=self.client or "lab client", fill=MUTED, font=(self.sans, 9))
        c.create_rectangle(sx, top, sx + bw, top + bh, fill=PANEL, outline=color, width=4 if hot else 2)
        c.create_text(sx + 14, top + 20, text="Metasploitable 2", anchor="w", fill=TXT, font=(self.sans, 12, "bold"))
        c.create_text(sx + 14, top + 42, text=self.target, anchor="w", fill=MUTED, font=(self.sans, 9))
        for p, (x, y) in where.items():
            t, col = self.flash.get(p, (0, CYAN))
            on = now - t < .7
            c.create_rectangle(x, y, x + (bw - 24) / 3 - 6, y + 27, fill=col if on else "#182836",
                               outline=SEV["Critical"] if p in self.extra else LINE)
            c.create_text(x + 6, y + 14, anchor="w", text=f"{p} {NAMES.get(p, '') if bw > 250 else ''}".strip(),
                          fill="#08121a" if on else TXT, font=(self.sans, 8))
        keep = []
        for d in self.dots:
            f = (now - d[0]) / .7
            if f < 1:
                keep.append(d)
                px, py = where.get(d[1], (sx, cy - 14))
                a, b = (kx + 62, cy), (px if d[1] in where else sx, py + 14)
                if d[3]:
                    a, b = b, a
                x, y = a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f
                c.create_line(a[0] + (b[0] - a[0]) * max(0, f - .12), a[1] + (b[1] - a[1]) * max(0, f - .12), x, y,
                              fill=d[2], width=2)
                c.create_oval(x - 4, y - 4, x + 4, y + 4, fill=d[2], outline="")
        self.dots = keep
        if self.banner and now - self.banner[0] < 5:
            _, sev, text = self.banner
            t = c.create_text(w / 2, 30, text=text, fill="#0b131b", font=(self.sans, 13, "bold"), width=w - 80)
            x0, y0, x1, y1 = c.bbox(t)
            c.create_rectangle(x0 - 18, y0 - 8, x1 + 18, y1 + 8, fill=SEV[sev], outline="")
            c.tag_raise(t)
        g = self.gauge
        g.delete("all")
        for i, s in enumerate(SEVERITY):
            g.create_rectangle(i * 50, 24, i * 50 + 46, 32, outline="", fill=SEV[s] if i <= self.level else "#1b2d3d")
        some = self.level or self.items
        g.create_text(246, 10, anchor="e", fill=color if some else MUTED, font=(self.sans, 10, "bold"),
                      text="Severity: " + (SEVERITY[self.level] if some else "none"))

    # ---- main loop -----------------------------------------------------
    def tick(self):
        now = time.time()
        step, self.last = min(.2, now - self.last), now
        if self.live:
            self.live_step(int(now))
        elif self.playing:
            self.pos = min(self.length, self.pos + step * self.speed)
            self.advance()
            if self.pos >= self.length:
                self.playing = False
                self.play.configure(text="Play")
        self.draw()
        self.draw_chart() if self.live else self.draw_timeline()
        self.after(40, self.tick)

    # ---- live ----------------------------------------------------------
    def live_step(self, second):
        while self.second < second:
            self.second += 1
            self.rate = self.rate[1:] + [0]
        try:
            batch = list(self.follow.poll(1500))
        except (ValueError, OSError) as e:
            self.state_label.configure(text=str(e), fg=SEV["Critical"])
            return
        self.packets += len(batch)
        self.rate[-1] += len(batch)
        for n, p in enumerate(batch):
            out = p[1] == self.target
            port = p[4] if out else p[5]
            self.client = p[2] if out else p[1]
            for a in self.detect.feed(p):
                self.show_port(a["port"] if not a["title"].startswith("Server opened") else None)
                self.raise_level(a["severity"], a["title"] + " detected")
                self.add_item(a, f"{fmt(a['time'])[11:]}  {a['title']}", a["severity"])
                if not self.list.curselection():
                    self.explain(a)
            if n % max(1, len(batch) // 8) == 0:
                col = SEV[SEVERITY[self.level]] if self.level else CYAN
                self.shoot(port, col, out)
                self.flash[port] = (time.time(), col)
        on = self.capture.running
        self.state_label.configure(fg=SEV["Info"] if on else MUTED, text=f"Capturing, {self.packets:,} packets" if on
                                   else f"Capture ended, {self.packets:,} packets. Finish the investigation, then open the replay.")

    def draw_chart(self):
        b = self.bar
        b.delete("all")
        w, top = b.winfo_width(), max(10, *self.rate)
        for i, v in enumerate(self.rate):
            x = i * w / 60
            b.create_rectangle(x, 72 - 50 * v / top, x + w / 60 - 2, 72, fill=CYAN if v else LINE, outline="")
        b.create_text(0, 8, anchor="w", fill=MUTED, font=(self.sans, 9),
                      text=f"Packets per second, last 60 seconds (peak {max(self.rate):,})")

    # ---- replay --------------------------------------------------------
    def toggle(self):
        if not self.playing and self.pos >= self.length:
            self.seek(0)
        self.playing = not self.playing
        self.play.configure(text="Pause" if self.playing else "Play")

    def faster(self):
        self.speed = {1: 2, 2: 4, 4: 1}[self.speed]
        self.speed_btn.configure(text=f"Speed {self.speed}x")

    def seek(self, pos, play=False):
        self.pos, self.shown, self.level, self.items = pos, 0, 0, []
        self.dots, self.extra, self.banner = [], [], None
        self.list.delete(0, "end")
        self.advance()
        if play:
            self.playing = True
            self.play.configure(text="Pause")

    def scrub(self, e):
        self.seek(max(0, min(1, e.x / max(1, self.bar.winfo_width()))) * self.length)

    def advance(self):
        while self.shown < len(self.frames) and self.frames[self.shown]["pos"] <= self.pos:
            x = self.frames[self.shown]
            self.shown += 1
            worst = max((SEVERITY.index(f["severity"]) for f in x["findings"]), default=0)
            sev = SEVERITY[worst] if x["findings"] else None
            self.client = x["ip"] or self.client
            self.show_port(None if x["outbound"] else x["port"])
            col = SEV[sev] if sev else CYAN
            if x["kind"] == "Port scan":
                for p in self.ports[:20]:
                    self.shoot(p, col)
                    self.flash[p] = (time.time(), col)
            elif x["port"]:
                for _ in range(min(6, x["count"])):
                    self.shoot(x["port"], col, x["outbound"])
                self.flash[x["port"]] = (time.time(), col)
            elif x["kind"] != "Exercise note":
                self.pulse = time.time()
            for f in x["findings"]:
                self.raise_level(f["severity"], f["title"])
            when = fmt(x["time"])[11:] if x["time"] else "after"
            self.add_item(x, f"{when}  {x['kind']}" + (f" x{x['count']}" if x["count"] > 1 else ""), sev)
        cur = self.frames[max(0, self.shown - 1)]
        self.when.configure(text=(fmt(cur["time"]) + " UTC") if cur["time"] else "Evidence review")

    def draw_timeline(self):
        b = self.bar
        b.delete("all")
        w = b.winfo_width()
        done = w * self.pos / self.length
        b.create_rectangle(0, 24, w, 30, fill=LINE, outline="")
        b.create_rectangle(0, 24, done, 30, fill=CYAN, outline="")
        for x in self.frames:
            px = max(5, w * x["pos"] / self.length)
            worst = max((SEVERITY.index(f["severity"]) for f in x["findings"]), default=-1)
            r = 7 if worst >= 0 else 4
            b.create_oval(px - r, 27 - r, px + r, 27 + r, outline=PANEL,
                          fill=SEV[SEVERITY[worst]] if worst >= 0 else MUTED)
        b.create_line(done, 8, done, 46, fill="#ffffff", width=2)

    def select(self, _):
        if not self.list.curselection():
            return
        self.explain(self.items[self.list.curselection()[0]])

    def explain(self, x):
        if self.live:
            self.tell([(x["title"] + "\n", "b"), (f"{x['severity']}, MITRE ATT&CK {x['mitre']}\n\n", "m"),
                       (x["detail"] + "\n\n", ""), ("Source: the running capture. Its SHA-256 is recorded when "
                                                    "the capture stops.", "m")])
            return
        if self.playing:
            self.toggle()
        parts = [(x["text"] + "\n", "b")]
        for f in x["findings"]:
            parts += [(f"\n{f['id']} {f['title']}\n", "b"), (f"{f['severity']}, {f['mitre']}\n", "m"),
                      (f["detail"] + "\n", "")]
        hashes = {}
        parts.append(("\nEvidence\n", "b"))
        for ref in list(dict.fromkeys(x["refs"]))[:12]:
            name, line, sha = live.evidence(self.case, ref)
            hashes[name] = sha
            parts += [(ref + "\n", "m"), (line + "\n" if line else "", "")]
        if len(x["refs"]) > 12:
            parts.append((f"and {len(x['refs']) - 12} more\n", "m"))
        for name, sha in hashes.items():
            parts.append((f"\nSHA-256 of {name}\n{sha}\n" if sha else f"\n{name}: note typed by the investigator\n", "m"))
        self.tell(parts)
