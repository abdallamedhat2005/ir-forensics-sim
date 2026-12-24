"""Case folder, evidence storage and a hash-chained chain-of-custody log."""
import hashlib
import json
import os
import re
import stat
import time
from datetime import datetime, timezone


def utc(ts=None):
    ts = time.time() if ts is None else ts
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Case:
    def __init__(self, root, case_id, **info):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", case_id):
            raise ValueError("Case ID: letters, digits, - and _ only")
        self.id = case_id
        self.dir = os.path.join(root, case_id)
        self.custody_path = os.path.join(self.dir, "custody.jsonl")
        self.info_path = os.path.join(self.dir, "case.json")
        os.makedirs(os.path.join(self.dir, "evidence"), exist_ok=True)
        self.info = {"id": case_id, "created": time.time(), "steps": [], "windows": []}
        if os.path.exists(self.info_path):
            with open(self.info_path, encoding="utf-8") as f:
                self.info.update(json.load(f))
        self.info.update({k: v for k, v in info.items() if v not in (None, "")})
        self.save()

    def save(self):
        self.write_json("case.json", self.info)

    def write_json(self, name, data):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    def read_json(self, name, default=None):
        p = os.path.join(self.dir, name)
        if not os.path.exists(p):
            return default
        with open(p, encoding="utf-8") as f:
            return json.load(f)

    # ---- custody -------------------------------------------------------
    def custody(self):
        if not os.path.exists(self.custody_path):
            return []
        with open(self.custody_path, encoding="utf-8") as f:
            return [json.loads(x) for x in f if x.strip()]

    @staticmethod
    def _entry_hash(entry):
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

    def record(self, action, item="", sha256="", size=0, source="", method=""):
        old = self.custody()
        e = {"seq": len(old) + 1, "time": utc(), "handler": self.info.get("investigator", ""),
             "action": action, "item": item, "sha256": sha256, "size": size,
             "source": source, "method": method,
             "prev": old[-1]["entry_hash"] if old else "0" * 64}
        e["entry_hash"] = self._entry_hash(e)
        with open(self.custody_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(e) + "\n")
        return e

    def new_evidence_path(self, rel):
        """Evidence is never overwritten: a second copy gets a numbered name."""
        path = os.path.join(self.dir, "evidence", *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        base, n = path, 2
        while os.path.exists(path):
            path = f"{base}.{n}"
            n += 1
        return path

    def seal(self, path, source, method):
        rel = os.path.relpath(path, self.dir).replace(os.sep, "/")
        os.chmod(path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
        self.record("COLLECTED", rel, sha256_file(path), os.path.getsize(path), source, method)
        return rel

    def add_evidence(self, rel, data, source, method):
        path = self.new_evidence_path(rel)
        with open(path, "wb") as f:
            f.write(data)
        return self.seal(path, source, method)

    def evidence(self):
        return [e for e in self.custody() if e["action"] == "COLLECTED"]

    def verify(self):
        """Return a list of problems; empty means everything matches."""
        bad, prev = [], "0" * 64
        for e in self.custody():
            if e["prev"] != prev or self._entry_hash(e) != e["entry_hash"]:
                bad.append(f"custody entry {e['seq']} was altered")
            prev = e["entry_hash"]
            if e["action"] == "COLLECTED":
                p = os.path.join(self.dir, *e["item"].split("/"))
                if not os.path.exists(p):
                    bad.append(f"missing: {e['item']}")
                elif sha256_file(p) != e["sha256"]:
                    bad.append(f"hash mismatch: {e['item']}")
        return bad

    def step(self, text, ts=None):
        self.info["steps"].append({"time": ts or time.time(), "text": text})
        self.save()
