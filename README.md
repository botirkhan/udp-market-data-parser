# Low-Latency UDP Market-Data Parser (SystemVerilog)

![ci](https://github.com/botirkhan/udp-market-data-parser/actions/workflows/ci.yml/badge.svg)

A **cut-through** Ethernet / IPv4 / UDP parser and market-data message decoder on a 64-bit
**AXI4-Stream** bus. It does not buffer packets. It pulls header fields out as each beat
arrives and emits a decoded add / cancel / trade message on the beat that carries the
message's last byte, while the rest of the packet is still arriving.

It is verified by replaying generated **pcap** traffic, with random input gaps and output
back-pressure, against a Python reference decoder. That runs on Vivado xsim locally and on
**cocotb + Verilator** in GitHub Actions. Each run reports latency in clock cycles for every
message type.

## Results

| | |
|---|---|
| Latency (line rate) | **3 cycles (19.2 ns at 156.25 MHz)** from the beat holding a message's last byte to the decoded message, for every message type (add, cancel and trade, 11,044 messages) |
| Throughput | one 64-bit beat per cycle (s_tready stays high when m_ready is high) |
| Timing | **156.25 MHz met** (10GbE 64-bit rate), WNS +0.086 ns, Artix-7 xc7a100t, placed and routed out of context. Fmax estimate 158 MHz. 181.8 and 200 MHz do **not** close (see [synth_results](docs/synth_results.md)). |
| Size | 1,084 LUTs, 1,538 FFs, 0 DSP, 0 BRAM |
| xsim regression | **9/9 runs pass**: 1 line-rate run plus 8 stress seeds (10–50% input gaps, 50–90% m_ready), 27,000 frames (4.89 MB), 103,635 messages, **932,850 checks, 0 mismatches, 0 SVA failures** |
| Counters | 14 per-reason packet and message counters match the model in every run |
| Stimulus coverage | every run hits 16/16 frame kinds, 24/24 message type × start lane, 24/24 message type × end lane, 22/22 VLAN × IHL |
| Mutation testing | **8/8 injected bugs caught** ([mutation_results](docs/mutation_results.md)) |
| CI (GitHub Actions) | model unit tests, Verilator lint, cocotb + Verilator pcap replay (3 clean configurations must pass, 8 mutants must fail) |

Full tables: [docs/test_results.md](docs/test_results.md) · [docs/synth_results.md](docs/synth_results.md) · [docs/mutation_results.md](docs/mutation_results.md)

## What it parses

```
Ethernet II  [optional 802.1Q tag]  ->  IPv4 (IHL 5..15, options skipped)  ->  UDP  ->  MDP-lite payload
```

Packets are accepted only if all of these hold: EtherType 0x0800, version 4, IHL ≥ 5, a
correct **IPv4 header checksum**, not a fragment, protocol 17, a consistent UDP length,
destination port == `cfg_udp_port`, and destination IP == `cfg_dst_ip` (0 = any). Every
other frame is counted by reason: runt, not_ipv4, bad_hdr, bad_cksum, fragment, not_udp,
filtered. Ethernet padding and trailers past the UDP length are ignored.

**MDP-lite** is a small fixed-layout feed format made up for this project (big-endian):

| | layout | length |
|---|---|---:|
| packet header | seq u32, msg_count u16 | 6 |
| message | len u16, type u8, body | |
| `A` add | order_id u64, side u8, qty u32, symbol 8 B, price u32 | 28 |
| `X` cancel | order_id u64, qty u32 | 15 |
| `E` trade | order_id u64, qty u32, match_id u64 | 23 |

Unknown types are skipped using `len` and counted. A known type with the wrong length is
skipped and counted as bad_len. A length below 11 or above 1024 is malformed, and the rest
of that packet is dropped. A packet that ends mid-message counts as truncated.

## How it works

```
s_axis ─► d1: header store (40 B), UDP port/length capture, checksum partial sums
       ─► d2: classify, payload byte window [lo, hi] for this beat
       ─► message assembler ─► m_* (type, seq, idx, order_id, side, qty, price, symbol, match_id)
```

* **Cut-through:** messages are decoded from a 28-byte assembly buffer plus the current
  beat. A message can start on any byte lane and straddle beats, and up to two messages
  can share a beat.
* **Checksum before payload:** the IPv4 header checksum is accumulated 4 words per beat. The
  IP header always ends at least one beat before the first payload byte, so the accept
  decision is ready without stalling.
* **Timing work:** the first version only reached ~55 MHz, because a 30-word checksum adder
  tree was evaluated in one cycle. Moving it to per-beat partial sums, capturing the UDP
  fields as their beat arrives (they never straddle beats, since the UDP header always starts
  at 2 mod 4), tracking "bytes remaining" in a register instead of recomputing it, and
  pipelining the counter increments brought it to 158 MHz with the same 3-cycle latency.
* **Back-pressure:** one global enable, `s_tready = !m_valid || m_ready`.

Assumptions: the MAC has already stripped and checked the FCS. tkeep is all ones except on
the tlast beat.

## Verification

* `model/mdp.py`: traffic generator (16 frame kinds: good, long, trailer, VLAN, IP options,
  malformed and truncated messages, wrong port or IP, TCP, ARP, IPv6, fragments, bad
  checksum, runts, IHL < 5, version 6, bad UDP length), pcap writer and reader, and a
  byte-by-byte reference decoder. Its own unit tests are in `tests/`.
* `tb/tb_replay.sv` (xsim): replays the beat stream with random gaps and back-pressure and
  logs every input handshake and output message with its cycle. `scripts/run_regression.py`
  compares every field and counter and computes latency per message type.
* `sva/mdp_sva.sv`: output stability under back-pressure, the s_tready rule, only known
  types on the output, no X on the handshakes, well-formed payload window, and assembler
  position bounds.
* `tb/cocotb/test_mdp.py`: the same pcap replay in cocotb on Verilator (CI).
* Mutation: 8 `BUG_*` defines (VLAN ignored, IHL fixed at 5, no checksum, fragments
  accepted, padding parsed, beat-straddle off-by-one, missed bad length after a message
  ends mid-beat, m_ready ignored). All 8 are caught locally, and the CI matrix requires each
  one to fail.

## Run it

```bat
run_sim.bat        :: xsim regression + mutants + Vivado timing sweep (Windows, Vivado 2026.1)
```
```sh
python scripts/run_regression.py --seeds 8 --pkts 3000 --mutate   # needs xvlog/xelab/xsim on PATH
python scripts/run_synth.py                                       # needs vivado on PATH
pytest -q tests
cd tb/cocotb && SEED=2 GAP=30 READY=70 make SIM=verilator          # cocotb 1.9 + Verilator 5
```

## Layout

```
rtl/mdp_parser.sv        parser + decoder
sva/mdp_sva.sv           assertions (bound in the xsim bench)
tb/tb_replay.sv          xsim pcap-replay bench
tb/cocotb/               cocotb test + Makefile (Verilator)
model/mdp.py             traffic generator, pcap I/O, reference decoder
scripts/                 regression, Vivado sweep (synth.tcl)
docs/, reports/          results (markdown, JUnit, JSON, Vivado reports)
ci/ci.yml                GitHub Actions workflow (copied to .github/workflows by push.bat)
```

MIT License.
