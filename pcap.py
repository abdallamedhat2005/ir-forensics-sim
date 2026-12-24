"""Small pcap reader (standard library only) that summarises IPv4 traffic."""
import re
import struct


MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
         b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}


def decode(link, d):
    """One frame -> (src, dst, proto, sport, dport, tcp_flags, payload), or None if not IPv4."""
    if link == 1:
        kind, off = d[12:14], 14
        if kind == b"\x81\x00":
            kind, off = d[16:18], 18
    elif link == 113:
        kind, off = d[14:16], 16
    elif link == 276:
        kind, off = d[0:2], 20
    elif link in (12, 101):
        kind, off = b"\x08\x00", 0
    else:
        raise ValueError(f"Unsupported capture link type {link}")
    ip = d[off:]
    if kind != b"\x08\x00" or len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl, proto = (ip[0] & 15) * 4, ip[9]
    total = struct.unpack("!H", ip[2:4])[0] or len(ip)
    if struct.unpack("!H", ip[6:8])[0] & 0x1FFF:
        return None
    src, dst = (".".join(map(str, ip[i:i + 4])) for i in (12, 16))
    seg = ip[ihl:total]
    if proto == 6 and len(seg) >= 20:
        sp, dp = struct.unpack("!HH", seg[:4])
        return src, dst, "tcp", sp, dp, seg[13], seg[(seg[12] >> 4) * 4:]
    if proto == 17 and len(seg) >= 8:
        sp, dp = struct.unpack("!HH", seg[:4])
        return src, dst, "udp", sp, dp, 0, seg[8:]
    return src, dst, str(proto), 0, 0, 0, b""


class Follower:
    """Reads a pcap file, also while tcpdump is still writing it."""

    def __init__(self, path):
        self.f, self.link = open(path, "rb"), None

    def close(self):
        self.f.close()

    def poll(self, limit=None):
        """Yield new packets; a half-written record is left for the next call."""
        if self.link is None:
            head = self.f.read(24)
            if len(head) < 24:
                self.f.seek(0)
                return
            if head[:4] not in MAGIC:
                raise ValueError("Not a classic pcap file (in Wireshark: Save As > pcap)")
            self.end, self.div = MAGIC[head[:4]]
            self.link = struct.unpack(self.end + "I", head[20:24])[0] & 0xFFFF
        n = 0
        while limit is None or n < limit:
            pos = self.f.tell()
            h = self.f.read(16)
            size = struct.unpack(self.end + "I", h[8:12])[0] if len(h) == 16 else 0
            d = self.f.read(size) if size <= 1 << 20 else b""
            if len(h) < 16 or len(d) < size:
                self.f.seek(pos)
                return
            n += 1
            sec, frac = struct.unpack(self.end + "II", h[:8])
            p = decode(self.link, d)
            if p:
                yield (sec + frac / self.div, *p)


def packets(path):
    """Yield (timestamp, src, dst, proto, sport, dport, tcp_flags, payload)."""
    f = Follower(path)
    try:
        yield from f.poll()
    finally:
        f.close()


def summarise(path):
    s = {"packets": 0, "bytes": 0, "first": None, "last": None}
    syn, conns, users, talkers = {}, {}, [], {}
    for ts, src, dst, proto, sp, dp, flags, data in packets(path):
        s["packets"] += 1
        s["bytes"] += len(data)
        s["first"] = s["first"] or ts
        s["last"] = ts
        talkers[(src, dst)] = talkers.get((src, dst), 0) + 1
        if proto != "tcp":
            continue
        if flags & 0x12 == 0x02:
            syn.setdefault((src, dst), {}).setdefault(dp, ts)
        elif flags & 0x12 == 0x12:
            # SYN/ACK comes from the server: the client is dst.
            conns.setdefault((dst, dp, src, sp), {"time": ts, "sent": 0, "received": 0})
        if data:
            if (src, sp, dst, dp) in conns:
                conns[(src, sp, dst, dp)]["sent"] += len(data)
            elif (dst, dp, src, sp) in conns:
                conns[(dst, dp, src, sp)]["received"] += len(data)
            if dp == 21:
                m = re.match(rb"USER ([^\r\n]{1,80})", data, re.I)
                if m:
                    users.append((ts, src, dst, m.group(1).decode(errors="replace")))
    s["syn"] = syn
    s["connections"] = [{"client": k[0], "server": k[2], "port": k[3], **v}
                        for k, v in conns.items()]
    s["ftp_users"] = users
    s["talkers"] = sorted(([a, b, n] for (a, b), n in talkers.items()), key=lambda x: -x[2])[:10]
    return s
