"""Reference model for the cut-through UDP market-data parser.

Everything the RTL is checked against lives here:
  * the MDP-lite message format (a small fixed-layout feed format made up for this project)
  * a traffic generator that builds Ethernet frames (good feed packets plus every kind of
    packet the parser has to reject or survive), and pcap read/write
  * reference_decode(): a byte-by-byte Python decoder that gives the expected message stream
    and the expected per-reason packet counters
  * frames_to_beats(): how frames map onto the 64-bit AXI4-Stream bus

MDP-lite (all multi-byte fields big-endian), carried in a UDP payload:
  packet header : seq u32, msg_count u16                                   (6 bytes)
  each message  : len u16 (whole message incl. len), type u8, body
      'A' add     : order_id u64, side u8 ('B'/'S'), qty u32, symbol 8s, price u32   len 28
      'X' cancel  : order_id u64, qty u32                                           len 15
      'E' trade   : order_id u64, qty u32, match_id u64                             len 23
  other types are skipped using len. len < 11 or len > 1024 is malformed: the rest of the
  packet is dropped (11 is the minimum, so a message's type and length bytes always arrive
  before its last beat). A known type with the wrong len is skipped and counted (bad_len).
"""
import random
import struct

MIN_MSG_LEN = 11
MAX_MSG_LEN = 1024
MSG_LEN = {0x41: 28, 0x58: 15, 0x45: 23}          # 'A', 'X', 'E'
TYPE_NAME = {0x41: "add", 0x58: "cancel", 0x45: "trade"}

# packet classification codes (same numbering as the RTL)
ACCEPT, RUNT, NOT_IPV4, BAD_HDR, BAD_CKSUM, FRAG, NOT_UDP, FILTERED = range(8)
CLASS_NAMES = ["accepted", "runt", "not_ipv4", "bad_hdr", "bad_cksum", "fragment",
               "not_udp", "filtered"]
MSG_COUNTERS = ["msgs", "unknown", "bad_len", "truncated", "malformed"]

DEFAULT_CFG = {"port": 26400, "ip": 0xEF010203}     # 239.1.2.3 multicast group

SYMBOLS = [b"ACME    ", b"ZETA    ", b"NOVA    ", b"QUBT    ", b"ORBX    ", b"LUMN    ",
           b"KITE    ", b"VOLT    "]


# --------------------------------------------------------------------------- message builders
def msg_add(oid, side, qty, sym, price):
    return struct.pack(">HBQBI8sI", 28, 0x41, oid, side, qty, sym, price)


def msg_cancel(oid, qty):
    return struct.pack(">HBQI", 15, 0x58, oid, qty)


def msg_trade(oid, qty, match):
    return struct.pack(">HBQIQ", 23, 0x45, oid, qty, match)


def msg_raw(length, mtype, rng):
    body = bytes(rng.getrandbits(8) for _ in range(max(0, length - 3)))
    return struct.pack(">HB", length & 0xFFFF, mtype) + body


def random_msg(rng, unknown_p=0.04, badlen_p=0.03):
    r = rng.random()
    if r < unknown_p:                                   # unknown type, skipped by length
        t = rng.choice([0x00, 0x42, 0x50, 0x55, 0x7F, 0xFF])
        return msg_raw(rng.randint(11, 60), t, rng)
    if r < unknown_p + badlen_p:                        # known type, wrong length
        t = rng.choice(list(MSG_LEN))
        L = rng.choice([x for x in range(11, 40) if x != MSG_LEN[t]])
        return msg_raw(L, t, rng)
    k = rng.random()
    oid = rng.getrandbits(64)
    if k < 0.5:
        return msg_add(oid, rng.choice(b"BS"), rng.randint(1, 10**6), rng.choice(SYMBOLS),
                       rng.randint(1, 2**32 - 1))
    if k < 0.75:
        return msg_cancel(oid, rng.randint(1, 10**6))
    return msg_trade(oid, rng.randint(1, 10**6), rng.getrandbits(64))


def mdp_payload(seq, msgs, count=None):
    return struct.pack(">IH", seq, len(msgs) if count is None else count) + b"".join(msgs)


# --------------------------------------------------------------------------- packet builders
def ip_checksum(hdr):
    if len(hdr) % 2:
        hdr += b"\0"
    s = sum(struct.unpack(f">{len(hdr) // 2}H", hdr))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ones_sum_ok(hdr):
    s = sum(struct.unpack(f">{len(hdr) // 2}H", hdr))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s == 0xFFFF


def ipv4(src, dst, proto, payload, ihl=5, flags_frag=0x4000, ident=0, ttl=64,
         bad_cksum=False, tot_len=None, version=4, rng=None):
    opts = b""
    if ihl > 5:
        n = (ihl - 5) * 4
        opts = bytes([0x01] * (n - 1) + [0x00])        # NOPs + End-of-options
    tl = (ihl * 4 + len(payload)) if tot_len is None else tot_len
    hdr = struct.pack(">BBHHHBBHII", (version << 4) | (ihl & 15), 0, tl & 0xFFFF, ident,
                      flags_frag, ttl, proto, 0, src, dst) + opts
    ck = ip_checksum(hdr)
    if bad_cksum:
        ck ^= (1 << (rng.randint(0, 15) if rng else 0))
    hdr = hdr[:10] + struct.pack(">H", ck) + hdr[12:]
    return hdr + payload


def udp(sport, dport, payload, length=None):
    L = 8 + len(payload) if length is None else length
    return struct.pack(">HHHH", sport, dport, L & 0xFFFF, 0) + payload   # checksum 0 = unused


def eth(ethertype, payload, vlan=None, dst=b"\x01\x00\x5e\x01\x02\x03",
        src=b"\x02\x11\x22\x33\x44\x55", pad=True):
    hdr = dst + src
    if vlan is not None:
        hdr += struct.pack(">HH", 0x8100, vlan)
    f = hdr + struct.pack(">H", ethertype) + payload
    if pad and len(f) < 60:                            # Ethernet minimum (FCS already stripped)
        f += b"\0" * (60 - len(f))
    return f


# --------------------------------------------------------------------------- traffic generator
KIND_WEIGHTS = [
    ("good", 52), ("good_long", 5), ("good_trailer", 3), ("malformed_len", 3),
    ("truncated", 3), ("wrong_port", 5), ("wrong_ip", 3), ("tcp", 4), ("arp", 3),
    ("ipv6", 3), ("fragment", 3), ("bad_cksum", 4), ("runt", 3), ("ihl_lt5", 1),
    ("ver6", 1), ("bad_udp_len", 2),
]


def gen_frame(rng, cfg, seq):
    kinds, weights = zip(*KIND_WEIGHTS)
    kind = rng.choices(kinds, weights)[0]
    vlan = rng.randint(1, 4094) if rng.random() < 0.25 else None
    ihl = 5 if rng.random() < 0.7 else rng.randint(6, 15)
    sip = 0x0A000000 | rng.getrandbits(16)
    dip = cfg["ip"]
    sport = rng.randint(1024, 65535)
    dport = cfg["port"]
    nmsg = rng.randint(0, 8) if kind != "good_long" else rng.randint(20, 50)
    msgs = [random_msg(rng) for _ in range(nmsg)]
    pay = mdp_payload(seq, msgs)
    frag = 0x4000
    proto = 17
    bad = False
    ulen = None
    ver = 4
    etype = 0x0800
    trailer = b""
    if kind == "malformed_len":
        pos = rng.randint(0, len(msgs))
        L = rng.choice([0, 1, 2, 5, 8, 9, 10, 1025, 2000, 0xFFFF])
        msgs.insert(pos, struct.pack(">HB", L, 0x41) + bytes(rng.getrandbits(8) for _ in range(12)))
        pay = mdp_payload(seq, msgs)
    elif kind == "wrong_port":
        dport = rng.choice([p for p in (cfg["port"] + 1, cfg["port"] - 1, 53, 319, 4789)])
    elif kind == "wrong_ip":
        dip = cfg["ip"] ^ (1 << rng.randint(0, 31))
    elif kind == "tcp":
        proto = 6
    elif kind == "fragment":
        frag = rng.choice([0x2000, 0x2000 | rng.randint(1, 100), rng.randint(1, 0x1FFF)])
    elif kind == "bad_cksum":
        bad = True
    elif kind == "ihl_lt5":
        ihl = rng.randint(0, 4)
    elif kind == "ver6":
        ver = 6
    elif kind == "bad_udp_len":
        ulen = rng.choice([0, 7, 8 + len(pay) + rng.randint(1, 40)])
    elif kind == "good_trailer":
        trailer = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 30)))
    if kind == "arp":
        return kind, eth(0x0806, bytes(rng.getrandbits(8) for _ in range(28)), vlan)
    if kind == "ipv6":
        return kind, eth(0x86DD, bytes(rng.getrandbits(8) for _ in range(rng.randint(40, 120))), vlan)
    if kind == "runt":
        return kind, bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 59)))
    seg = udp(sport, dport, pay, ulen)
    if kind == "ihl_lt5":
        hdr = struct.pack(">BBHHHBBHII", (4 << 4) | ihl, 0, 20 + len(seg), 0, 0x4000, 64, 17, 0, sip, dip)
        hdr = hdr[:10] + struct.pack(">H", ip_checksum(hdr)) + hdr[12:]
        return kind, eth(etype, hdr + seg, vlan)
    ip = ipv4(sip, dip, proto, seg, ihl=ihl, flags_frag=frag, ident=rng.getrandbits(16),
              bad_cksum=bad, version=ver, rng=rng)
    f = eth(etype, ip + trailer, vlan)
    if kind == "truncated":                            # frame cut short inside the payload
        P = (18 if vlan is not None else 14) + ihl * 4 + 8
        f = f[:rng.randint(P + 1, max(P + 1, len(f) - 1))]
    return kind, f


def gen_frames(seed, n, cfg=DEFAULT_CFG):
    rng = random.Random(seed)
    frames, kinds = [], []
    for i in range(n):
        k, f = gen_frame(rng, cfg, seq=(seed << 20) + i)
        frames.append(f)
        kinds.append(k)
    return frames, kinds


# --------------------------------------------------------------------------- pcap
def write_pcap(path, frames):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, f in enumerate(frames):
            fh.write(struct.pack("<IIII", i // 1000000, i % 1000000, len(f), len(f)))
            fh.write(f)


def read_pcap(path):
    data = open(path, "rb").read()
    magic = struct.unpack("<I", data[:4])[0]
    endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    off, frames = 24, []
    while off + 16 <= len(data):
        _, _, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        frames.append(data[off:off + incl])
        off += incl
    return frames


# --------------------------------------------------------------------------- reference decoder
def be(b):
    return int.from_bytes(b, "big")


def classify(f, cfg):
    """Return (class code, payload start P, payload end) for one frame."""
    n = len(f)
    if n < 14:
        return RUNT, 0, 0
    vlan = be(f[12:14]) == 0x8100
    if vlan and n < 18:
        return RUNT, 0, 0
    ib = 18 if vlan else 14
    if be(f[ib - 2:ib]) != 0x0800:
        return NOT_IPV4, 0, 0
    if n < ib + 20:
        return RUNT, 0, 0
    ver, ihl = f[ib] >> 4, f[ib] & 15
    if ver != 4:
        return NOT_IPV4, 0, 0
    if ihl < 5:
        return BAD_HDR, 0, 0
    if n < ib + ihl * 4:
        return RUNT, 0, 0
    if not ones_sum_ok(f[ib:ib + ihl * 4]):
        return BAD_CKSUM, 0, 0
    ff = be(f[ib + 6:ib + 8])
    if ff & 0x2000 or ff & 0x1FFF:
        return FRAG, 0, 0
    if f[ib + 9] != 17:
        return NOT_UDP, 0, 0
    u = ib + ihl * 4
    if n < u + 8:
        return RUNT, 0, 0
    tot = be(f[ib + 2:ib + 4])
    ulen = be(f[u + 4:u + 6])
    if ulen < 8 or ulen + ihl * 4 > tot:
        return BAD_HDR, 0, 0
    dip = be(f[ib + 16:ib + 20])
    if be(f[u + 2:u + 4]) != cfg["port"] or (cfg["ip"] != 0 and dip != cfg["ip"]):
        return FILTERED, 0, 0
    return ACCEPT, u + 8, u + ulen


def decode_payload(f, P, Pend, stats):
    """Yield (msg dict, offset of the message's last byte in the frame)."""
    end = min(Pend, len(f))
    pay = f[P:end]
    if len(pay) < 6:
        if len(pay) > 0:
            stats["truncated"] += 1
        return
    seq = be(pay[0:4])
    pos, idx = 6, 0
    while pos < len(pay):
        if len(pay) - pos < 2:
            stats["truncated"] += 1
            return
        L = be(pay[pos:pos + 2])
        if L < MIN_MSG_LEN or L > MAX_MSG_LEN:
            stats["malformed"] += 1
            return
        if pos + L > len(pay):
            stats["truncated"] += 1
            return
        m = pay[pos:pos + L]
        t = m[2]
        if t in MSG_LEN:
            if L != MSG_LEN[t]:
                stats["bad_len"] += 1
            else:
                rec = {"type": t, "seq": seq, "idx": idx, "order_id": be(m[3:11]),
                       "side": 0, "qty": 0, "price": 0, "symbol": 0, "match_id": 0}
                if t == 0x41:
                    rec.update(side=m[11], qty=be(m[12:16]), symbol=be(m[16:24]), price=be(m[24:28]))
                elif t == 0x58:
                    rec.update(qty=be(m[11:15]))
                else:
                    rec.update(qty=be(m[11:15]), match_id=be(m[15:23]))
                stats["msgs"] += 1
                yield rec, P + pos + L - 1
        else:
            stats["unknown"] += 1
        idx = (idx + 1) & 0xFFFF
        pos += L


def reference_decode(frames, cfg=DEFAULT_CFG):
    """Expected output. Each message also records the global AXI beat index of its last
    byte ('beat') and of its packet's first beat ('sof_beat'), used for latency."""
    stats = {k: 0 for k in CLASS_NAMES + MSG_COUNTERS}
    stats["pkts"] = 0
    out = []
    beat0 = 0
    for fi, f in enumerate(frames):
        stats["pkts"] += 1
        code, P, Pend = classify(f, cfg)
        stats[CLASS_NAMES[code]] += 1
        if code == ACCEPT:
            for rec, last in decode_payload(f, P, Pend, stats):
                rec.update(frame=fi, beat=beat0 + last // 8, sof_beat=beat0)
                out.append(rec)
        beat0 += (len(f) + 7) // 8
    return out, stats


# --------------------------------------------------------------------------- AXI4-Stream mapping
def frames_to_beats(frames):
    """64-bit AXI4-Stream beats: byte i of a beat is tdata[8i+7:8i] (standard lane order)."""
    beats = []
    for f in frames:
        for o in range(0, len(f), 8):
            chunk = f[o:o + 8]
            data = int.from_bytes(chunk, "little")
            keep = (1 << len(chunk)) - 1
            beats.append((data, keep, int(o + 8 >= len(f))))
    return beats


FIELDS = ["type", "seq", "idx", "order_id", "side", "qty", "price", "symbol", "match_id"]


if __name__ == "__main__":
    fr, kinds = gen_frames(1, 2000)
    msgs, st = reference_decode(fr)
    print(len(msgs), st)
