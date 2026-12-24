"""Incident report: one content model, rendered to HTML and PDF."""
import html
import os
import platform
import sys

from .analyze import fmt
from .case import utc

COLORS = {"Critical": "#8e1b1b", "High": "#c2410c", "Medium": "#a16207", "Low": "#1d5fa8", "Info": "#5b6470"}
FIXES = [
    ("vsftpd", "Remove vsftpd 2.3.4 and install a maintained, verified package; block FTP at the firewall.", "Immediate"),
    ("password guessing", "Add fail2ban or MaxAuthTries, and use SSH keys instead of passwords.", "Immediate"),
    ("Account compromised", "Disable the account, reset every password on the server and end open sessions.", "Immediate"),
    ("New local account", "Remove the unknown account after preserving its home folder as evidence.", "Immediate"),
    ("unexpected port", "Close the port, stop its process and allow only required ports inbound.", "Immediate"),
    ("New listening", "Close the port, stop its process and allow only required ports inbound.", "Immediate"),
    ("Outbound", "Block outbound connections from servers by default and alert on exceptions.", "Short term"),
    ("Web attack", "Patch the web applications, validate input and place a WAF in front of them.", "Short term"),
    ("Web scanner", "Rate-limit requests and alert on scanner User-Agents and 404 bursts.", "Short term"),
    ("Port scan", "Segment the network and alert on port scans with an IDS such as Suricata.", "Short term"),
    ("files on the server", "Rebuild the server from a trusted image and monitor files with AIDE.", "Short term"),
    ("Scheduled task", "Remove the unauthorised cron entry and restrict who may use cron.", "Immediate"),
    ("setuid", "Remove the setuid bit or file and audit setuid programs regularly.", "Immediate"),
    ("Log shrank", "Forward logs to a separate, append-only log server.", "Short term"),
]
GENERAL = [("Forward logs to a central server and synchronise clocks with NTP.", "Long term"),
           ("Keep an asset and patch inventory, and retire unsupported systems.", "Long term"),
           ("Rehearse the incident response plan and repeat this exercise after the fixes.", "Long term")]


def build(case, a):
    """Return a list of blocks: (h|p|kv|table|topology, ...)."""
    i, B = case.info, []
    H = lambda t: B.append(("h", t))
    P = lambda t: B.append(("p", t))
    T = lambda head, rows, widths, empty="None.": B.append(("table", head, rows, widths)) if rows else P(empty)
    ev, bad, F = case.evidence(), case.verify(), a["findings"]
    timed = [e["time"] for e in a["events"] if not e["investigator"]]

    H("1. Executive summary")
    P((f"The investigation found evidence that the server {i.get('target')} was accessed without authorisation. "
       if a["compromised"] else
       f"The investigation did not find proof that the server {i.get('target')} was compromised. ")
      + f"It produced {len(F)} finding(s); the highest severity is {a['severity']}.")
    P(a["root_cause"])
    B.append(("kv", [("Overall severity", a["severity"]), ("Root-cause confidence", a["root_confidence"]),
                     ("First related event", fmt(min(timed, default=None)) + " UTC"),
                     ("Last related event", fmt(max(timed, default=None)) + " UTC"),
                     ("Evidence integrity", "Verified: all hashes match" if ev and not bad else
                      "FAILED: " + "; ".join(bad[:3]) if bad else "No evidence collected")]))
    H("2. Incident description")
    P(i.get("description") or "No description was entered.")
    P("This was a simulated incident in an authorised, isolated laboratory.")
    H("3. Lab topology and affected systems")
    B.append(("topology", ["Kali Linux", "exercise and forensic workstation"],
              f"isolated network ({i.get('iface') or 'any'})", ["Metasploitable 2", i.get("target", "")]))
    T(["System", "Address", "Role"], [["Metasploitable 2", i.get("target", ""), "Affected server"],
      ["Kali Linux", "same lab network", f"Packet capture and analysis ({platform.system()})"]], [30, 25, 45])
    H("4. Methodology and evidence collection plan")
    P("The work follows NIST SP 800-86 (collection, examination, analysis, reporting), NIST SP 800-61 for incident "
      "response, and ISO/IEC 27037 for identifying, collecting and preserving digital evidence. Techniques are "
      "labelled with MITRE ATT&CK.")
    has = lambda part: any(f"/{part}/" in e["item"] for e in ev)
    T(["Phase", "What was done"], [
        ["Preparation", "Baseline of ports, accounts, cron, setuid programs and file hashes before the exercise"
         if has("baseline") else "Not done: no baseline was taken"],
        ["Identification", "Packet capture on Kali during the exercise"
         if has("network") else "Not done: no packet capture was taken"],
        ["Collection", "Volatile data first (RFC 3227): connections, processes, sessions; then system state and logs"
         if has("volatile") else "Not done: the server's state was not collected"],
        ["Preservation", "SHA-256 at collection, read-only files, hash-chained custody log"],
        ["Examination", "Parsing of auth, FTP and web logs, and of the packet capture"],
        ["Analysis", "Correlation by time and address, and comparison with the baseline"]], [22, 78])
    P("Incident response lifecycle and its status in this case:")
    T(["Phase", "Status"], [
        ["Preparation", "Baseline taken" if has("baseline") else "No baseline"],
        ["Detection and analysis", f"{len(F)} finding(s), {len(a['iocs'])} indicator(s); see sections 5 to 9"],
        ["Containment, eradication and recovery", "Actions are recommended in section 10; this tool does not perform them"],
        ["Post-incident activity", "This report, its recommendations and the investigator's notes"]], [35, 65])
    P(f"Times are in UTC. The server clock differed from Kali by {i.get('clock_offset', 0)} second(s); log times "
      "were corrected by this value.")
    H("5. Findings")
    T(["ID", "Severity", "Finding", "ATT&CK", "Confidence"],
      [[f["id"], f["severity"], f["title"], f["mitre"], f["confidence"]] for f in F], [8, 12, 38, 28, 14],
      "No rule matched the collected evidence.")
    for f in F:
        B.append(("finding", f))
    H("6. Incident timeline")
    rows = [[fmt(e["time"]), e["kind"], e["text"] + (" [investigator]" if e["investigator"] else ""), e["ref"]]
            for e in a["events"]]
    if len(rows) > 150:
        P(f"The first 75 and last 75 of {len(rows)} events are shown; analysis.json has all of them.")
        rows = rows[:75] + rows[-75:]
    T(["Time (UTC)", "Type", "Event", "Source"], rows, [18, 14, 46, 22], "No events were reconstructed.")
    H("7. Network traffic analysis")
    for n in a["network"]:
        B.append(("kv", [("File", n["file"]), ("Packets", f"{n['packets']:,}"),
                         ("Period", f"{fmt(n['first'])} to {fmt(n['last'])} UTC"),
                         ("Accepted TCP connections", str(len(n["connections"])))]))
        T(["Source", "Destination", "Packets"], [[x[0], x[1], f"{x[2]:,}"] for x in n["talkers"]], [40, 40, 20])
    if not a["network"]:
        P("No packet capture was analysed.")
    H("8. Indicators of compromise")
    T(["Type", "Value", "Reason"], [[x["type"], x["value"], x["why"]] for x in a["iocs"][:80]], [16, 54, 30],
      "No indicators are supported by the evidence.")
    H("9. Root cause and impact")
    P(a["root_cause"])
    P("Confidence: " + a["root_confidence"])
    T(["Area", "Impact", "Basis"], [list(x) for x in a["impact"]], [20, 20, 60])
    H("10. Recommendations")
    recs, seen = [], set()
    for f in F:
        for key, text, when in FIXES:
            if key.lower() in f["title"].lower() and text not in seen:
                seen.add(text)
                recs.append([when, text, f["id"]])
    order = ["Immediate", "Short term", "Long term"]
    recs.sort(key=lambda r: order.index(r[0]))
    T(["Priority", "Action", "Finding"], recs + [[w, t, "General"] for t, w in GENERAL], [16, 70, 14])
    H("11. Investigator's notes")
    P(i.get("notes") or "No notes were entered.")
    H("12. Limitations")
    for x in a["limits"] + ["Findings come from fixed rules; each one should be confirmed in the cited source.",
                            "The exercise and the capture used the same Kali machine, so its address appears in both roles.",
                            "FTP log times are assumed to be in the server's local time."]:
        P("- " + x)
    H("Appendix A. Evidence register")
    T(["Item", "SHA-256", "Bytes"], [[e["item"].replace("evidence/", ""), e["sha256"], f"{e['size']:,}"]
                                     for e in ev], [34, 52, 14])
    H("Appendix B. Chain of custody")
    T(["#", "Time", "Handler", "Action", "Item"], [[str(e["seq"]), e["time"], e["handler"], e["action"], e["item"]]
                                                 for e in case.custody()], [6, 24, 18, 18, 34])
    return B


def meta(case):
    i = case.info
    return [("Case ID", case.id), ("Investigator", i.get("investigator", "")), ("Affected system", i.get("target", "")),
            ("Report date", utc()), ("Classification", "TLP:AMBER - course laboratory use")]


CSS = """@page{size:A4;margin:16mm}body{font:15px/1.55 'Segoe UI','DejaVu Sans',sans-serif;color:#1d2530;
max-width:980px;margin:32px auto;padding:0 20px}h1{font-size:30px;margin:0 0 4px}h2{font-size:20px;margin:34px 0 8px;
border-bottom:1px solid #cfd6de;padding-bottom:4px;break-after:avoid}table{border-collapse:collapse;width:100%;
table-layout:fixed;margin:10px 0;font-size:13px}th,td{border:1px solid #d8dee5;padding:6px 8px;text-align:left;
vertical-align:top;overflow-wrap:anywhere}th{background:#eef2f6}tr{break-inside:avoid}.f{border:1px solid #d8dee5;
padding:10px 14px;margin:12px 0;break-inside:avoid}.f b.s{color:#fff;padding:1px 8px;font-size:12px}
.t{display:flex;align-items:center;gap:12px;text-align:center;margin:16px 0}.t div{border:1px solid #6b7785;
padding:12px;flex:1}.t span{flex:1;border-top:2px solid #6b7785;padding-top:4px;font-size:13px}"""


def to_html(case, blocks):
    e = lambda x: html.escape(str(x))
    kv = lambda rows: "<table>" + "".join(f"<tr><th style='width:30%'>{e(k)}</th><td>{e(v)}</td></tr>"
                                          for k, v in rows) + "</table>"
    o = [f"<!DOCTYPE html><html lang='en'><meta charset='utf-8'><title>Incident report {e(case.id)}</title>"
         f"<style>{CSS}</style><h1>Digital Forensics and Incident Report</h1>", kv(meta(case))]
    for b in blocks:
        if b[0] == "h":
            o.append(f"<h2>{e(b[1])}</h2>")
        elif b[0] == "p":
            o.append(f"<p>{e(b[1])}</p>")
        elif b[0] == "kv":
            o.append(kv(b[1]))
        elif b[0] == "table":
            o.append("<table><tr>" + "".join(f"<th style='width:{w}%'>{e(h)}</th>" for h, w in zip(b[1], b[3])) + "</tr>"
                     + "".join("<tr>" + "".join(f"<td>{e(c)}</td>" for c in r) + "</tr>" for r in b[2]) + "</table>")
        elif b[0] == "topology":
            o.append(f"<div class='t'><div><b>{e(b[1][0])}</b><br>{e(b[1][1])}</div><span>{e(b[2])}</span>"
                     f"<div><b>{e(b[3][0])}</b><br>{e(b[3][1])}</div></div>")
        elif b[0] == "finding":
            f = b[1]
            o.append(f"<div class='f'><b>{e(f['id'])} {e(f['title'])}</b> <b class='s' style='background:"
                     f"{COLORS[f['severity']]}'>{e(f['severity'])}</b><br>{e(f['detail'])}<br><small>Time: "
                     f"{e(fmt(f['time']))} UTC. Evidence: {e(', '.join(f['refs']))}</small></div>")
    return "\n".join(o) + "</html>"


def to_pdf(case, blocks, path):
    # The PDF library ships with the project; an installed copy is used if there is one.
    vendor = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vendor")
    if vendor not in sys.path:
        sys.path.append(vendor)
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    font, bold, d = "Helvetica", "Helvetica-Bold", "/usr/share/fonts/truetype/dejavu/"
    if os.path.exists(d + "DejaVuSans.ttf") and os.path.exists(d + "DejaVuSans-Bold.ttf"):
        font, bold = "DV", "DVB"
        pdfmetrics.registerFont(TTFont(font, d + "DejaVuSans.ttf"))
        pdfmetrics.registerFont(TTFont(bold, d + "DejaVuSans-Bold.ttf"))
    S = lambda n, size, f=font, **k: ParagraphStyle(n, fontName=f, fontSize=size, leading=size * 1.4,
                                                    splitLongWords=1, wordWrap="CJK" if n == "cell" else None, **k)
    body, h1, h2 = S("body", 9.5, spaceAfter=5), S("h1", 20, bold, spaceAfter=10), \
        S("h2", 13, bold, spaceBefore=12, spaceAfter=5, keepWithNext=1)
    cell, head = S("cell", 7.5), S("head", 7.5, bold)
    e = lambda x: html.escape(str(x))
    W = A4[0] - 90
    line = colors.HexColor("#d0d7de")

    def table(rows, widths, header=True):
        data = [[Paragraph(e(c), head if (header and n == 0) or (not header and j == 0) else cell)
                 for j, c in enumerate(r)] for n, r in enumerate(rows)]
        t = Table(data, [W * w / 100 for w in widths], repeatRows=1 if header else 0)
        shade = ("BACKGROUND", (0, 0), (-1, 0) if header else (0, -1), colors.HexColor("#eef2f6"))
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .5, line), ("VALIGN", (0, 0), (-1, -1), "TOP"), shade]))
        return [t, Spacer(1, 8)]

    out = [Paragraph("Digital Forensics and Incident Report", h1)] + table(meta(case), [30, 70], False)
    for b in blocks:
        if b[0] == "h":
            out.append(Paragraph(e(b[1]), h2))
        elif b[0] == "p":
            out.append(Paragraph(e(b[1]).replace("\n", "<br/>"), body))
        elif b[0] == "kv":
            out += table(b[1], [30, 70], False)
        elif b[0] == "table":
            out += table([b[1]] + b[2], b[3])
        elif b[0] == "topology":
            t = Table([[Paragraph(f"<b>{e(b[1][0])}</b><br/>{e(b[1][1])}", cell), Paragraph(e("<--  " + b[2] + "  -->"), cell),
                        Paragraph(f"<b>{e(b[3][0])}</b><br/>{e(b[3][1])}", cell)]], [W * .35, W * .3, W * .35])
            t.setStyle(TableStyle([("BOX", (0, 0), (0, 0), 1, colors.grey), ("BOX", (2, 0), (2, 0), 1, colors.grey)]))
            out += [t, Spacer(1, 8)]
        elif b[0] == "finding":
            f = b[1]
            out.append(Paragraph(f"<b>{e(f['id'])} {e(f['title'])}</b> <font color='{COLORS[f['severity']]}'>"
                                 f"[{f['severity']}]</font><br/>{e(f['detail'])}<br/><font size='7.5'>Time: "
                                 f"{fmt(f['time'])} UTC. Evidence: {e(', '.join(f['refs']))}</font>", body))

    def footer(c, doc):
        c.setFont(font, 7.5)
        c.drawString(45, 24, f"Case {case.id}")
        c.drawRightString(A4[0] - 45, 24, f"Page {doc.page}")
    SimpleDocTemplate(path, pagesize=A4, leftMargin=45, rightMargin=45, topMargin=45, bottomMargin=45,
                      title=f"Incident report {case.id}", author=case.info.get("investigator", "")
                      ).build(out, onFirstPage=footer, onLaterPages=footer)


def generate(case, log=print):
    a = case.read_json("analysis.json")
    if not a:
        raise RuntimeError("Run the analysis first")
    blocks, files = build(case, a), []
    path = os.path.join(case.dir, f"Incident_Report_{case.id}.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(to_html(case, blocks))
    files.append(path)
    try:
        pdf = path[:-4] + "pdf"
        to_pdf(case, blocks, pdf)
        files.append(pdf)
    except ImportError:
        log("PDF skipped: python3-reportlab is not installed. The HTML report is ready.")
    from .case import sha256_file
    for p in files:
        case.record("REPORT", os.path.basename(p), sha256_file(p), os.path.getsize(p))
    return files
