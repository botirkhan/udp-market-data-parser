# Vivado implementation (out of context, xc7a100tcsg324-1, Vivado 2026.1)

Placed and routed (opt, place, phys_opt, route). Fmax estimate = 1 / (period - WNS). LUTs/FFs are Slice LUTs / Slice Registers from report_utilization. Inputs and outputs are unconstrained ports (out of context), so only register-to-register paths are timed.

| clock period | target | WNS | met | Fmax est. | LUTs | FFs | DSP | BRAM | logic levels | critical path |
|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---|
| 6.4 ns | 156.25 MHz | +0.086 ns | yes | 158.4 MHz | 1,084 | 1,538 | 0 | 0 | 7 | `mbuf_reg[2][7]/C` -> `m_match_id_reg[1]/R` |
| 5.5 ns | 181.82 MHz | -1.032 ns | no | 153.1 MHz | 1,160 | 1,538 | 0 | 0 | 14 | `cks_acc_reg[1]/C` -> `d2_ck_reg/D` |
| 5.0 ns | 200.0 MHz | -1.335 ns | no | 157.9 MHz | 1,211 | 1,543 | 0 | 0 | 10 | `hdr_reg[13][4]/C` -> `d2_post_reg[0]/D` |
