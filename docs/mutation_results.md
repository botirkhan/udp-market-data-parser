# Mutation results

Each bug is injected with a `BUG_*` define and run on a line-rate run (seed 100) and a stress run (gaps + back-pressure). Caught = any run fails.

| mutant | bug | runs failed | first error |
|---|---|---:|---|
| `BUG_VLAN_IGNORED` | 802.1Q tag not recognised (IP header assumed at byte 14) | 2/2 | msg 6 (frame 1): fields ['type', 'seq', 'order_id', 'qty', 'match_id'] exp ['0x58', '0x6400001', '0xd6ddd9df7f1305a', '0 |
| `BUG_IHL_FIXED` | IPv4 options ignored when locating the UDP header (IHL taken as 5) | 2/2 | msg 0 (frame 0): fields ['type', 'seq', 'order_id', 'side', 'qty', 'price', 'symbol'] exp ['0x41', '0x6400000', '0x1484f |
| `BUG_NO_CKSUM` | IPv4 header checksum not checked | 2/2 | msg 293 (frame 78): fields ['seq', 'idx', 'order_id', 'qty'] exp ['0x640004e', '0x0', '0x64b9a870e837838d', '0xdce51'] g |
| `BUG_FRAG_ACCEPT` | IP fragments accepted | 2/2 | msg 65 (frame 26): fields ['type', 'seq', 'order_id', 'side', 'qty', 'price', 'symbol', 'match_id'] exp ['0x41', '0x6400 |
| `BUG_PADDING` | UDP length ignored: Ethernet padding/trailer parsed as messages | 2/2 | counter truncated: rtl 46 != model 44 |
| `BUG_STRADDLE` | off-by-one merging a message that straddles two beats | 2/2 | msg 0 (frame 0): fields ['seq', 'order_id', 'qty', 'symbol'] exp ['0x6400000', '0x1484f4071f0e4b4a', '0x436f5', '0x41434 |
| `BUG_NEXT_LEN` | bad length of a message starting mid-beat not detected | 2/2 | counter unknown: rtl 204 != model 201 |
| `BUG_BACKPRESSURE` | m_ready ignored: output overwritten under back-pressure | 1/2 | msg 6 (frame 0): fields ['type', 'seq', 'idx', 'order_id', 'side', 'qty', 'price', 'symbol'] exp ['0x58', '0x100000', '0 |

**8/8 injected bugs caught.**
