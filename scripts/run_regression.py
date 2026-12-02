#!/usr/bin/env python3
"""pcap-replay regression for the UDP market-data parser on Vivado xsim.

  python scripts/run_regression.py                       # line-rate run + 8 stress seeds
  python scripts/run_regression.py --mutate              # also every injected bug
  python scripts/run_regression.py --seeds 2 --pkts 500 --mutate

Per run: generate a pcap (model/mdp.py), turn it into AXI4-Stream beats, replay it through
the RTL in xsim with random input gaps / output back-pressure, then compare every decoded
message and every counter against the Python reference decoder and measure latency.

Needs xvlog/xelab/xsim on PATH (run_sim.bat calls Vivado's settings64.bat first). Writes:
  docs/test_results.md      per-run results, latency per message type, stimulus coverage
  docs/mutation_results.md  which check caught each injected bug
  reports/junit.xml, reports/regression.json
Exit code 0 only if every clean run passes and every mutant is caught.
"""
import argparse
import functools
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from xml.sax.saxutils import escape

print = functools.partial(print, flush=True)
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "model"))
import mdp  # noqa: E402

SOURCES = ["sva/mdp_sva.sv", "rtl/mdp_parser.sv", "tb/tb_replay.sv"]
MUTANTS = {
    "BUG_VLAN_IGNORED": "802.1Q tag not recognised (IP header assumed at byte 14)",
    "BUG_IHL_FIXED":    "IPv4 options ignored when locating the UDP header (IHL taken as 5)",
    "BUG_NO_CKSUM":     "IPv4 header checksum not checked",
    "BUG_FRAG_ACCEPT":  "IP fragments accepted",
    "BUG_PADDING":      "UDP length ignored: Ethernet padding/trailer parsed as messages",
    "BUG_STRADDLE":     "off-by-one merging a message that straddles two beats",
    "BUG_NEXT_LEN":     "bad length of a message starting mid-beat not detected",
    "BUG_BACKPRESSURE": "m_ready ignored: output overwritten under back-pressure",
}
CLOCK_MHZ = 156.25


def tool(name):
    for cand in (name, name + ".bat", name + ".exe"):
        p = shutil.which(cand)
        if p:
            return p
    sys.exit(f"[run] ERROR: {name} not found on PATH - run Vivado's settings64.bat first")


def sh(cmd, cwd, log):
    with open(log, "a", encoding="utf-8", errors="replace") as f:
        f.write("\n$ " + " ".join(map(str, cmd)) + "\n")
        f.flush()
        return subprocess.run(cmd, cwd=cwd, stdout=f, stderr=subprocess.STDOUT,
                              shell=(os.name == "nt")).returncode


def build(variant, build_root):
    d = build_root / variant
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True, exist_ok=True)
    log = d / "build.log"
    cmd = [tool("xvlog"), "-sv"]
    if variant != "clean":
        cmd += ["-d", variant]
    cmd += [str(ROOT / s) for s in SOURCES]
    if sh(cmd, d, log) != 0:
        return None, log
    if sh([tool("xelab"), "tb_replay", "-s", "snap", "-timescale", "1ns/1ps"], d, log) != 0:
        return None, log
    return d, log


def make_stim(d, seed, npkts):
    frames, kinds = mdp.gen_frames(seed, npkts)
    mdp.write_pcap(d / f"traffic_s{seed}.pcap", frames)
    frames = mdp.read_pcap(d / f"traffic_s{seed}.pcap")      # replay what is in the pcap
    beats = mdp.frames_to_beats(frames)
    with open(d / f"stim_s{seed}.txt", "w") as fh:
        for data, keep, last in beats:
            fh.write(f"{data:016x} {keep:02x} {last}\n")
    return frames, kinds, beats


def run_xsim(d, seed, gap, ready):
    out = d / f"out_s{seed}_g{gap}_r{ready}.txt"
    log = d / f"xsim_s{seed}_g{gap}_r{ready}.log"
    for p in (out, log):
        if p.exists():
            p.unlink()
    opts = d / f"xsim_s{seed}_g{gap}_r{ready}.opts"
    opts.write_text("\n".join([
        "-R",
        "-testplusarg", f"STIM=stim_s{seed}.txt",
        "-testplusarg", f"OUT={out.name}",
        "-testplusarg", f"SEED={seed}",
        "-testplusarg", f"GAP={gap}",
        "-testplusarg", f"READY={ready}",
        "-testplusarg", f"PORT={mdp.DEFAULT_CFG['port']}",
        "-testplusarg", f"IP={mdp.DEFAULT_CFG['ip']}",
    ]) + "\n")
    t0 = time.time()
    sh([tool("xsim"), "snap", "-f", opts.name], d, log)
    return out, log, time.time() - t0


def parse_out(path):
    ins, outs, stats, ended = {}, [], {}, False
    if not path.exists():
        return ins, outs, stats, ended
    for line in path.read_text().splitlines():
        p = line.split()
        if not p:
            continue
        if p[0] == "I":
            ins[int(p[1])] = int(p[2])
        elif p[0] == "O":
            outs.append({
                "valid_cyc": int(p[1]), "hs_cyc": int(p[2]), "type": int(p[3], 16),
                "seq": int(p[4], 16), "idx": int(p[5]), "order_id": int(p[6], 16),
                "side": int(p[7], 16), "qty": int(p[8], 16), "price": int(p[9], 16),
                "symbol": int(p[10], 16), "match_id": int(p[11], 16)})
        elif p[0] == "S":
            stats[p[1]] = int(p[2])
        elif p[0] == "END":
            ended = True
    return ins, outs, stats, ended


def coverage(frames, kinds, exp):
    """Stimulus coverage: which interesting cases the run actually exercised."""
    bins = {}
    bins["frame kinds"] = (len(set(kinds)), len(mdp.KIND_WEIGHTS))
    lanes = set()
    for m in exp:
        L = mdp.MSG_LEN[m["type"]]
        lanes.add((m["type"], (m["_last_off"] - L + 1) & 7))   # lane of the message's first byte
    bins["msg type x start lane"] = (len(lanes), 24)
    vi = set()
    for f, k in zip(frames, kinds):
        if len(f) >= 18 and int.from_bytes(f[12:14], "big") == 0x8100:
            ib, v = 18, 1
        else:
            ib, v = 14, 0
        if k.startswith("good") and len(f) > ib:
            vi.add((v, f[ib] & 15))
    bins["vlan x ihl (good pkts)"] = (len(vi), 22)
    ends = {(m["type"], m["_last_off"] & 7) for m in exp}    # lane of the message's last byte
    bins["msg type x end lane"] = (len(ends), 24)
    return bins


def annotate(frames, exp):
    """Add last-byte offset / straddle info to expected messages (for coverage)."""
    # recompute offsets by re-decoding each accepted frame
    by_frame = defaultdict(list)
    for m in exp:
        by_frame[m["frame"]].append(m)
    for fi, ms in by_frame.items():
        code, P, Pend = mdp.classify(frames[fi], mdp.DEFAULT_CFG)
        st = Counter()
        offs = [last for _, last in mdp.decode_payload(frames[fi], P, Pend, st)]
        for m, last in zip(ms, offs):
            L = mdp.MSG_LEN[m["type"]]
            m["_last_off"] = last


def check_run(frames, exp, exp_stats, ins, outs, stats, ended, beats):
    errors = []
    if not ended:
        errors.append("simulation did not finish (no END line)")
    if len(ins) != len(beats):
        errors.append(f"input beats accepted {len(ins)} != {len(beats)}")
    n = min(len(exp), len(outs))
    mism = 0
    for i in range(n):
        e, o = exp[i], outs[i]
        bad = [k for k in mdp.FIELDS if e[k] != o[k]]
        if bad:
            mism += 1
            if mism <= 5:
                errors.append(f"msg {i} (frame {e['frame']}): fields {bad} "
                              f"exp {[hex(e[k]) for k in bad]} got {[hex(o[k]) for k in bad]}")
    if len(outs) != len(exp):
        errors.append(f"message count {len(outs)} != expected {len(exp)}")
    for k, v in exp_stats.items():
        if stats.get(k) != v:
            errors.append(f"counter {k}: rtl {stats.get(k)} != model {v}")
    if stats.get("sva_fail", 0):
        errors.append(f"{stats['sva_fail']} SVA failures")
    checks = n * len(mdp.FIELDS) + len(exp_stats) + 1
    return errors, mism, checks


def latency(exp, outs, ins):
    lat = defaultdict(list)
    sof = defaultdict(list)
    for e, o in zip(exp, outs):
        if e["beat"] in ins:
            lat[e["type"]].append(o["valid_cyc"] - ins[e["beat"]])
            sof[e["type"]].append(o["valid_cyc"] - ins[e["sof_beat"]])
    return lat, sof


def one_run(d, seed, npkts, gap, ready, label):
    frames, kinds, beats = make_stim(d, seed, npkts)
    exp, exp_stats = mdp.reference_decode(frames)
    out, log, dt = run_xsim(d, seed, gap, ready)
    ins, outs, stats, ended = parse_out(out)
    errors, mism, checks = check_run(frames, exp, exp_stats, ins, outs, stats, ended, beats)
    lat, sof = latency(exp, outs, ins)
    annotate(frames, exp)
    cov = coverage(frames, kinds, exp)
    return {
        "label": label, "seed": seed, "gap": gap, "ready": ready, "pkts": len(frames),
        "beats": len(beats), "bytes": sum(len(f) for f in frames), "msgs": len(exp),
        "out_msgs": len(outs), "mismatches": mism, "checks": checks,
        "cycles": stats.get("cycles", 0), "sva_fail": stats.get("sva_fail", 0),
        "stats": stats, "exp_stats": exp_stats, "errors": errors, "pass": not errors,
        "time_s": round(dt, 1), "kinds": dict(Counter(kinds)),
        "lat": {mdp.TYPE_NAME[t]: v for t, v in lat.items()},
        "sof_lat": {mdp.TYPE_NAME[t]: v for t, v in sof.items()},
        "coverage": cov, "log": log.name,
    }


def lat_summary(vals):
    if not vals:
        return "-"
    return f"{min(vals)} / {statistics.mean(vals):.2f} / {max(vals)}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=8, help="stress seeds (random gaps + back-pressure)")
    ap.add_argument("--pkts", type=int, default=3000, help="frames per run")
    ap.add_argument("--mutate", action="store_true")
    ap.add_argument("--mutant-seeds", type=int, default=2)
    ap.add_argument("--mutant-pkts", type=int, default=1500)
    ap.add_argument("--only-mutants", action="store_true")
    a = ap.parse_args()

    build_root = Path(tempfile.gettempdir()) / "mdp_build"
    build_root.mkdir(exist_ok=True)
    results = {"clean": [], "mutants": {}, "config": vars(a)}
    ok = True

    plan = [(100, 0, 100, "line-rate")]                     # seed 100: no gaps, always ready
    gaps = [(10, 90), (30, 70), (50, 50), (20, 80)]
    for s in range(1, a.seeds + 1):
        g, r = gaps[(s - 1) % len(gaps)]
        plan.append((s, g, r, "stress"))

    if not a.only_mutants:
        print("[run] building clean")
        d, blog = build("clean", build_root)
        if d is None:
            print(blog.read_text(errors="replace")[-3000:])
            sys.exit("[run] build failed")
        for seed, g, r, label in plan:
            res = one_run(d, seed, a.pkts, g, r, label)
            results["clean"].append(res)
            ok &= res["pass"]
            print(f"[run] clean seed={seed:<3} {label:9} gap={g:2}% ready={r:3}%  "
                  f"pkts={res['pkts']} msgs={res['out_msgs']}/{res['msgs']} "
                  f"checks={res['checks']} mism={res['mismatches']} sva={res['sva_fail']} "
                  f"{'PASS' if res['pass'] else 'FAIL'} ({res['time_s']}s)")
            for e in res["errors"][:8]:
                print("        ", e)

    if a.mutate:
        mplan = [(100, 0, 100, "line-rate")] + [(s, 30, 70, "stress") for s in range(1, a.mutant_seeds)]
        for mut, desc in MUTANTS.items():
            print(f"[run] building {mut}")
            d, blog = build(mut, build_root)
            runs = []
            if d is None:
                runs.append({"build_failed": True, "errors": ["build failed"], "pass": False})
            else:
                for seed, g, r, label in mplan:
                    res = one_run(d, seed, a.mutant_pkts, g, r, label)
                    runs.append({k: res[k] for k in ("seed", "gap", "ready", "label", "errors",
                                                      "pass", "mismatches", "sva_fail")})
            caught = all(not x["pass"] for x in runs) if runs else False
            any_caught = any(not x["pass"] for x in runs)
            results["mutants"][mut] = {"desc": desc, "runs": runs, "caught": any_caught,
                                       "caught_all_runs": caught}
            ok &= any_caught
            first = next((x["errors"][0] for x in runs if x["errors"]), "")
            print(f"[run] {mut:18} {'CAUGHT' if any_caught else 'MISSED'} "
                  f"({sum(not x['pass'] for x in runs)}/{len(runs)} runs)  {first[:110]}")

    write_reports(results)
    print(f"[run] overall: {'PASS' if ok else 'FAIL'}")
    sys.exit(0 if ok else 1)


def write_reports(results):
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "reports").mkdir(exist_ok=True)
    clean = results["clean"]
    if clean:
        lines = ["# Test results (Vivado xsim, pcap replay)", "",
                 f"Clock for cycle counts: {CLOCK_MHZ} MHz (6.4 ns). Each run replays a freshly "
                 "generated pcap through the RTL and compares every decoded message field and "
                 "every packet/message counter against `model/mdp.py`.", "",
                 "| seed | mode | gap % | ready % | frames | beats | messages | checks | mismatches | SVA fails | result | sim time |",
                 "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|"]
        for r in clean:
            lines.append(f"| {r['seed']} | {r['label']} | {r['gap']} | {r['ready']} | {r['pkts']:,} | "
                         f"{r['beats']:,} | {r['out_msgs']:,}/{r['msgs']:,} | {r['checks']:,} | "
                         f"{r['mismatches']} | {r['sva_fail']} | {'PASS' if r['pass'] else 'FAIL'} | "
                         f"{r['time_s']} s |")
        tot = {k: sum(r[k] for r in clean) for k in ("pkts", "beats", "msgs", "checks", "mismatches", "bytes")}
        lines += ["", f"**Total:** {sum(r['pass'] for r in clean)}/{len(clean)} runs pass, "
                  f"{tot['pkts']:,} frames ({tot['bytes']:,} bytes), {tot['msgs']:,} messages, "
                  f"{tot['checks']:,} checks, {tot['mismatches']} mismatches.", ""]
        lr = next((r for r in clean if r["label"] == "line-rate"), None)
        if lr:
            lines += ["## Latency (line-rate run: no input gaps, m_ready always high)", "",
                      "Last byte -> message: cycles from the cycle the beat holding the message's "
                      "last byte is on s_axis to the first cycle the message is valid on m_*. "
                      "SOF -> message: from the frame's first beat.", "",
                      "| type | messages | last byte -> msg (min / mean / max) | SOF -> msg (min / mean / max) |",
                      "|---|---:|---|---|"]
            for t in ("add", "cancel", "trade"):
                v = lr["lat"].get(t, [])
                s = lr["sof_lat"].get(t, [])
                lines.append(f"| {t} | {len(v):,} | {lat_summary(v)} | {lat_summary(s)} |")
            lines.append("")
        allst = defaultdict(list)
        for r in clean:
            if r["label"] == "stress":
                for t, v in r["lat"].items():
                    allst[t] += v
        if allst:
            lines += ["## Latency under stress (random gaps and back-pressure, all stress seeds)", "",
                      "| type | messages | last byte -> msg (min / mean / max) |", "|---|---:|---|"]
            for t in ("add", "cancel", "trade"):
                lines.append(f"| {t} | {len(allst[t]):,} | {lat_summary(allst[t])} |")
            lines.append("")
        agg = Counter()
        for r in clean:
            agg.update(r["exp_stats"])
        lines += ["## Packet and message counters (all runs, RTL == model in every run)", "",
                  "| counter | total |", "|---|---:|"]
        for k in mdp.CLASS_NAMES + mdp.MSG_COUNTERS:
            lines.append(f"| {k} | {agg[k]:,} |")
        kinds = Counter()
        for r in clean:
            kinds.update(r["kinds"])
        lines += ["", "## Stimulus mix (all runs)", "", "| frame kind | count |", "|---|---:|"]
        for k, _ in mdp.KIND_WEIGHTS:
            lines.append(f"| {k} | {kinds[k]:,} |")
        lines += ["", "## Stimulus coverage (per run, worst case)", "", "| bin set | hit | of |", "|---|---:|---:|"]
        for name in clean[0]["coverage"]:
            hits = [r["coverage"][name][0] for r in clean]
            of = clean[0]["coverage"][name][1]
            lines.append(f"| {name} | {min(hits):,} | {of if of else '-'} |")
        (ROOT / "docs" / "test_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    if results["mutants"]:
        lines = ["# Mutation results", "",
                 "Each bug is injected with a `BUG_*` define and run on a line-rate run "
                 "(seed 100) and a stress run (gaps + back-pressure). Caught = any run fails.", "",
                 "| mutant | bug | runs failed | first error |", "|---|---|---:|---|"]
        for m, r in results["mutants"].items():
            first = next((x["errors"][0] for x in r["runs"] if x["errors"]), "-")
            nf = sum(not x["pass"] for x in r["runs"])
            lines.append(f"| `{m}` | {r['desc']} | {nf}/{len(r['runs'])} | {first.replace('|', '/')[:120]} |")
        caught = sum(r["caught"] for r in results["mutants"].values())
        lines += ["", f"**{caught}/{len(results['mutants'])} injected bugs caught.**"]
        (ROOT / "docs" / "mutation_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # junit + json
    cases = []
    for r in clean:
        name = f"clean_seed{r['seed']}_{r['label']}"
        body = "" if r["pass"] else f"<failure message=\"{escape('; '.join(r['errors'])[:500])}\"/>"
        cases.append(f'  <testcase classname="mdp_parser" name="{name}" time="{r["time_s"]}">{body}</testcase>')
    for m, r in results["mutants"].items():
        body = "" if r["caught"] else "<failure message=\"mutant not caught\"/>"
        cases.append(f'  <testcase classname="mutants" name="{m}">{body}</testcase>')
    fails = sum("<failure" in c for c in cases)
    (ROOT / "reports" / "junit.xml").write_text(
        f'<?xml version="1.0"?>\n<testsuite name="mdp_parser" tests="{len(cases)}" failures="{fails}">\n'
        + "\n".join(cases) + "\n</testsuite>\n")
    slim = {"clean": [{k: v for k, v in r.items() if k not in ("lat", "sof_lat")} |
                      {"lat_summary": {t: lat_summary(v) for t, v in r["lat"].items()},
                       "sof_lat_summary": {t: lat_summary(v) for t, v in r["sof_lat"].items()}}
                      for r in clean],
            "mutants": results["mutants"], "config": results["config"]}
    (ROOT / "reports" / "regression.json").write_text(json.dumps(slim, indent=1, default=str))


if __name__ == "__main__":
    main()
