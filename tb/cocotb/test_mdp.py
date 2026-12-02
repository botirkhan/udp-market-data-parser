"""cocotb pcap-replay test for mdp_parser (runs on Verilator in CI).

Generates a pcap with model/mdp.py, replays it into s_axis with random input gaps and random
m_ready back-pressure, and checks every decoded message and every counter against the
Python reference decoder. Also reports latency in clock cycles per message type.

Environment: SEED (1), NPKTS (1500), GAP (% idle input cycles, 30), READY (% m_ready, 70)
"""
import os
import random
import sys
from collections import defaultdict
from pathlib import Path

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import FallingEdge, ReadOnly

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "model"))
import mdp  # noqa: E402

STAT_PORTS = {
    "pkts": "stat_pkts", "accepted": "stat_accepted", "runt": "stat_runt",
    "not_ipv4": "stat_not_ipv4", "bad_hdr": "stat_bad_hdr", "bad_cksum": "stat_bad_cksum",
    "fragment": "stat_fragment", "not_udp": "stat_not_udp", "filtered": "stat_filtered",
    "msgs": "stat_msgs", "unknown": "stat_unknown", "bad_len": "stat_bad_len",
    "truncated": "stat_truncated", "malformed": "stat_malformed",
}
OUT_PORTS = {"type": "m_type", "seq": "m_seq", "idx": "m_idx", "order_id": "m_order_id",
             "side": "m_side", "qty": "m_qty", "price": "m_price", "symbol": "m_symbol",
             "match_id": "m_match_id"}


@cocotb.test()
async def pcap_replay(dut):
    seed = int(os.getenv("SEED", "1"))
    npkts = int(os.getenv("NPKTS", "1500"))
    gap = int(os.getenv("GAP", "30"))
    ready = int(os.getenv("READY", "70"))
    cfg = mdp.DEFAULT_CFG

    frames, _ = mdp.gen_frames(seed, npkts, cfg)
    pcap = Path(f"traffic_s{seed}.pcap")
    mdp.write_pcap(pcap, frames)
    frames = mdp.read_pcap(pcap)
    exp, exp_stats = mdp.reference_decode(frames, cfg)
    beats = mdp.frames_to_beats(frames)
    rng = random.Random(seed * 7919 + gap * 31 + ready)

    cocotb.start_soon(Clock(dut.clk, 6400, units="ps").start())   # 156.25 MHz
    dut.cfg_udp_port.value = cfg["port"]
    dut.cfg_dst_ip.value = cfg["ip"]
    dut.s_tvalid.value = 0
    dut.s_tdata.value = 0
    dut.s_tkeep.value = 0
    dut.s_tlast.value = 0
    dut.m_ready.value = 0
    dut.rst_n.value = 0
    for _ in range(4):
        await FallingEdge(dut.clk)
    dut.rst_n.value = 1

    bi, cyc, tail = 0, 0, 0
    accepted = False
    tvalid = 0
    valid_since = None
    ins, outs = {}, []
    while tail < 200:
        await FallingEdge(dut.clk)
        if accepted:
            bi += 1
        hold = tvalid and not accepted              # AXI: valid stays until taken
        if bi < len(beats) and (hold or rng.randrange(100) >= gap):
            d, k, last = beats[bi]
            dut.s_tdata.value = d
            dut.s_tkeep.value = k
            dut.s_tlast.value = last
            tvalid = 1
        else:
            tvalid = 0
        dut.s_tvalid.value = tvalid
        dut.m_ready.value = int(rng.randrange(100) < ready)
        await ReadOnly()
        accepted = bool(tvalid and int(dut.s_tready.value))
        if accepted:
            ins[bi] = cyc
        mv = int(dut.m_valid.value)
        if mv and valid_since is None:
            valid_since = cyc
        if mv and int(dut.m_ready.value):
            rec = {k: int(getattr(dut, p).value) for k, p in OUT_PORTS.items()}
            rec["valid_cyc"] = valid_since
            outs.append(rec)
            valid_since = None
        cyc += 1
        if bi >= len(beats) or (bi == len(beats) - 1 and accepted):
            tail += 1

    # ---- compare
    errors = []
    mism = 0
    for i, (e, o) in enumerate(zip(exp, outs)):
        bad = [k for k in mdp.FIELDS if e[k] != o[k]]
        if bad:
            mism += 1
            if mism <= 5:
                errors.append(f"msg {i} frame {e['frame']} fields {bad}")
    if len(outs) != len(exp):
        errors.append(f"message count {len(outs)} != expected {len(exp)}")
    for k, port in STAT_PORTS.items():
        got = int(getattr(dut, port).value)
        if got != exp_stats[k]:
            errors.append(f"counter {k}: rtl {got} != model {exp_stats[k]}")
    if len(ins) != len(beats):
        errors.append(f"accepted {len(ins)} of {len(beats)} beats")

    lat = defaultdict(list)
    for e, o in zip(exp, outs):
        if e["beat"] in ins:
            lat[mdp.TYPE_NAME[e["type"]]].append(o["valid_cyc"] - ins[e["beat"]])
    checks = min(len(exp), len(outs)) * len(mdp.FIELDS) + len(STAT_PORTS) + 1
    lat_s = " ".join(f"lat_{t}={min(v)}/{sum(v) / len(v):.2f}/{max(v)}" for t, v in sorted(lat.items()) if v)
    dut._log.info(f"MDP_RESULT pass={int(not errors)} seed={seed} gap={gap} ready={ready} "
                  f"frames={len(frames)} beats={len(beats)} msgs={len(outs)}/{len(exp)} "
                  f"checks={checks} mismatches={mism} cycles={cyc} {lat_s}")
    for e in errors[:10]:
        dut._log.error(e)
    assert not errors, errors[0]
