# Test results (Vivado xsim, pcap replay)

Clock for cycle counts: 156.25 MHz (6.4 ns). Each run replays a freshly generated pcap through the RTL and compares every decoded message field and every packet/message counter against `model/mdp.py`.

| seed | mode | gap % | ready % | frames | beats | messages | checks | mismatches | SVA fails | result | sim time |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|
| 100 | line-rate | 0 | 100 | 3,000 | 67,562 | 11,044/11,044 | 99,411 | 0 | 0 | PASS | 4.7 s |
| 1 | stress | 10 | 90 | 3,000 | 70,659 | 11,882/11,882 | 106,953 | 0 | 0 | PASS | 3.6 s |
| 2 | stress | 30 | 70 | 3,000 | 69,785 | 11,398/11,398 | 102,597 | 0 | 0 | PASS | 3.7 s |
| 3 | stress | 50 | 50 | 3,000 | 69,316 | 11,565/11,565 | 104,100 | 0 | 0 | PASS | 3.8 s |
| 4 | stress | 20 | 80 | 3,000 | 68,444 | 11,356/11,356 | 102,219 | 0 | 0 | PASS | 3.6 s |
| 5 | stress | 10 | 90 | 3,000 | 69,391 | 11,605/11,605 | 104,460 | 0 | 0 | PASS | 3.7 s |
| 6 | stress | 30 | 70 | 3,000 | 68,826 | 11,412/11,412 | 102,723 | 0 | 0 | PASS | 3.6 s |
| 7 | stress | 50 | 50 | 3,000 | 69,758 | 11,746/11,746 | 105,729 | 0 | 0 | PASS | 3.9 s |
| 8 | stress | 20 | 80 | 3,000 | 69,187 | 11,627/11,627 | 104,658 | 0 | 0 | PASS | 3.7 s |

**Total:** 9/9 runs pass, 27,000 frames (4,889,883 bytes), 103,635 messages, 932,850 checks, 0 mismatches.

## Latency (line-rate run: no input gaps, m_ready always high)

Last byte -> message: cycles from the cycle the beat holding the message's last byte is on s_axis to the first cycle the message is valid on m_*. SOF -> message: from the frame's first beat.

| type | messages | last byte -> msg (min / mean / max) | SOF -> msg (min / mean / max) |
|---|---:|---|---|
| add | 5,513 | 3 / 3.00 / 3 | 12 / 38.01 / 168 |
| cancel | 2,778 | 3 / 3.00 / 3 | 10 / 36.75 / 158 |
| trade | 2,753 | 3 / 3.00 / 3 | 11 / 37.47 / 164 |

## Latency under stress (random gaps and back-pressure, all stress seeds)

| type | messages | last byte -> msg (min / mean / max) |
|---|---:|---|
| add | 46,368 | 3 / 3.00 / 3 |
| cancel | 22,995 | 3 / 3.16 / 12 |
| trade | 23,228 | 3 / 3.01 / 12 |

## Packet and message counters (all runs, RTL == model in every run)

| counter | total |
|---|---:|
| accepted | 18,176 |
| runt | 188 |
| not_ipv4 | 2,585 |
| bad_hdr | 833 |
| bad_cksum | 1,098 |
| fragment | 837 |
| not_udp | 1,047 |
| filtered | 2,236 |
| msgs | 103,635 |
| unknown | 4,306 |
| bad_len | 3,324 |
| truncated | 747 |
| malformed | 820 |

## Stimulus mix (all runs)

| frame kind | count |
|---|---:|
| good | 14,349 |
| good_long | 1,353 |
| good_trailer | 836 |
| malformed_len | 820 |
| truncated | 818 |
| wrong_port | 1,418 |
| wrong_ip | 818 |
| tcp | 1,047 |
| arp | 873 |
| ipv6 | 831 |
| fragment | 837 |
| bad_cksum | 1,098 |
| runt | 799 |
| ihl_lt5 | 293 |
| ver6 | 270 |
| bad_udp_len | 540 |

## Stimulus coverage (per run, worst case)

| bin set | hit | of |
|---|---:|---:|
| frame kinds | 16 | 16 |
| msg type x start lane | 24 | 24 |
| vlan x ihl (good pkts) | 22 | 22 |
| msg type x end lane | 24 | 24 |
