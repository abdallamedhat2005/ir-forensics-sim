#!/usr/bin/env python3
"""Finish an investigation from the command line when the GUI is stuck.

It reuses an existing case (keeps the baseline and the network capture already
on disk), then: stops/seals the capture, collects the evidence if that has not
been done yet, verifies integrity, analyses, and writes the report. Safe to run
again - finished steps are skipped.
"""
import getpass
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
sys.path.insert(0, HERE)

from forensics import analyze, collect, report          # noqa: E402
from forensics.case import Case                          # noqa: E402

CASE_ID = sys.argv[1] if len(sys.argv) > 1 else "IR-2026-001"
ROOT = os.path.join(HERE, "cases")


def log(msg):
    print("   " + str(msg), flush=True)


def main():
    if not os.path.exists(os.path.join(ROOT, CASE_ID, "case.json")):
        sys.exit(f"No case {CASE_ID} under {ROOT}. Pass the Case ID as an argument.")
    case = Case(ROOT, CASE_ID)
    ip = case.info.get("target")
    user = case.info.get("investigator")  # not the ssh user; ssh user is separate
    ssh_user = "msfadmin"
    print(f"Case {CASE_ID}  target {ip}", flush=True)

    # 1) Seal the network capture if the GUI never did.
    pcap = os.path.join(case.dir, "evidence", "network", "capture.pcap")
    sealed = any(e["item"].endswith("network/capture.pcap") and e["action"] == "COLLECTED"
                 for e in case.custody())
    if os.path.exists(pcap) and not sealed:
        size = os.path.getsize(pcap)
        case.seal(pcap, "Kali capture interface", "tcpdump -i " + (case.info.get("iface") or "any"))
        print(f"1/5 Capture sealed ({size} bytes)", flush=True)
    elif sealed:
        print("1/5 Capture already sealed - kept", flush=True)
    else:
        print("1/5 No capture file found - skipping (host evidence still collected)", flush=True)

    # 2) Collect host evidence over SSH, unless it is already there.
    if any("/volatile/" in e["item"] for e in case.evidence()):
        print("2/5 Host evidence already collected - kept", flush=True)
    else:
        print(f"2/5 Collecting host evidence from {ssh_user}@{ip} (the server is slow)...", flush=True)
        pw = getpass.getpass(f"    SSH password for {ssh_user}@{ip}: ")
        remote = collect.Remote(ip, ssh_user, pw, os.path.join(case.dir, "known_hosts"))
        collect.collect(case, remote, log)
        print("    done", flush=True)

    # 3) Verify integrity.
    bad = case.verify()
    case.record("VERIFIED" if not bad else "VERIFICATION FAILED", method="; ".join(bad))
    if bad:
        print("3/5 Integrity problems:", flush=True)
        for b in bad:
            print("    - " + b, flush=True)
    else:
        print(f"3/5 Integrity OK - all {len(case.evidence())} evidence files match their SHA-256", flush=True)

    # 4) Analyse.
    r = analyze.Analysis(case).run()
    print(f"4/5 Analysis: {len(r['findings'])} findings, {len(r['events'])} timeline events, "
          f"{len(r['iocs'])} indicators", flush=True)
    print("    " + r["root_cause"], flush=True)

    # 5) Report.
    paths = report.generate(case)
    print("5/5 Report written:", flush=True)
    for p in paths:
        print("    " + p, flush=True)
    print("\nDONE. Open the PDF above.", flush=True)


if __name__ == "__main__":
    main()
