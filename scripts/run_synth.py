#!/usr/bin/env python3
"""Vivado implementation sweep for mdp_parser (out of context, xc7a100tcsg324-1).

  python scripts/run_synth.py                    # 6.4 ns (156.25 MHz) and tighter periods
  python scripts/run_synth.py --periods 6.4 5.0
  python scripts/run_synth.py --report-only      # rebuild the doc from saved reports

Writes docs/synth_results.md, reports/synth.json and reports/p<period>_*.rpt.
Fmax estimate per run = 1 / (period - WNS).
"""
import argparse
import functools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

print = functools.partial(print, flush=True)
ROOT = Path(__file__).resolve().parent.parent


def util(rpt):
    """Slice LUTs / Slice Registers / DSPs / BRAM tiles from report_utilization."""
    t = Path(rpt).read_text()

    def get(name):
        return int(re.search(r"^\| " + re.escape(name) + r"\s*\|\s*(\d+)", t, re.M).group(1))
    return {"luts": get("Slice LUTs"), "ffs": get("Slice Registers"), "dsps": get("DSPs"),
            "bram": get("Block RAM Tile")}


def write_doc(rows):
    (ROOT / "reports" / "synth.json").write_text(json.dumps(rows, indent=1))
    lines = ["# Vivado implementation (out of context, xc7a100tcsg324-1, Vivado 2026.1)", "",
             "Placed and routed (opt, place, phys_opt, route). Fmax estimate = 1 / (period - WNS). "
             "LUTs/FFs are Slice LUTs / Slice Registers from report_utilization. Inputs and "
             "outputs are unconstrained ports (out of context), so only register-to-register "
             "paths are timed.", "",
             "| clock period | target | WNS | met | Fmax est. | LUTs | FFs | DSP | BRAM | logic levels | critical path |",
             "|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---|"]
    for r in rows:
        lines.append(f"| {r['period_ns']} ns | {r['target_mhz']} MHz | {r['wns_ns']:+.3f} ns | "
                     f"{'yes' if r['met'] else 'no'} | {r['fmax_mhz']} MHz | {r['luts']:,} | "
                     f"{r['ffs']:,} | {r['dsps']} | {r['bram']} | {r['logic_levels']} | "
                     f"`{r['startpoint']}` -> `{r['endpoint']}` |")
    (ROOT / "docs" / "synth_results.md").write_text("\n".join(lines) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--periods", type=float, nargs="+", default=[6.4, 5.5, 5.0])
    ap.add_argument("--report-only", action="store_true")
    a = ap.parse_args()
    (ROOT / "reports").mkdir(exist_ok=True)
    if a.report_only:
        rows = json.loads((ROOT / "reports" / "synth.json").read_text())
        for r in rows:
            r.update(util(ROOT / "reports" / f"p{r['period_ns']}_utilization.rpt"))
        write_doc(rows)
        return
    viv = shutil.which("vivado") or shutil.which("vivado.bat")
    if not viv:
        sys.exit("vivado not on PATH - run settings64.bat first")
    rows = []
    for p in a.periods:
        out = Path(tempfile.gettempdir()) / "mdp_synth" / f"p{p}"
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        log = out / "vivado.log"
        print(f"[synth] period {p} ns ...")
        with open(log, "w") as f:
            subprocess.run([viv, "-mode", "batch", "-nojournal", "-nolog", "-source",
                            str(ROOT / "scripts" / "synth.tcl"), "-tclargs", str(p), str(out)],
                           cwd=out, stdout=f, stderr=subprocess.STDOUT, shell=(os.name == "nt"))
        sfile = out / "summary.txt"
        if not sfile.exists():
            print(f"[synth] FAILED, see {log}")
            continue
        s = dict(line.split(" ", 1) for line in sfile.read_text().splitlines())
        wns = float(s["wns_ns"])
        r = {"period_ns": p, "target_mhz": round(1000 / p, 2), "wns_ns": wns, "met": wns >= 0,
             "fmax_mhz": round(1000 / (p - wns), 1), **util(out / "utilization.rpt"),
             "logic_levels": int(s["logic_levels"]), "startpoint": s["startpoint"],
             "endpoint": s["endpoint"]}
        for rpt in ("utilization.rpt", "timing_summary.rpt", "critical_path.rpt"):
            text = (out / rpt).read_text()
            for tmp in {tempfile.gettempdir(), os.path.realpath(tempfile.gettempdir())}:
                text = text.replace(tmp, "%TEMP%")          # no local paths in the repo
            (ROOT / "reports" / f"p{p}_{rpt}").write_text(text)
        rows.append(r)
        print(f"[synth] {p} ns: WNS {wns:+.3f} ns, {'MET' if wns >= 0 else 'NOT met'}, "
              f"~{r['fmax_mhz']} MHz, {r['luts']} LUTs, {r['ffs']} FFs, {r['logic_levels']} levels")
    write_doc(rows)


if __name__ == "__main__":
    main()
