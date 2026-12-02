"""Unit tests for the Python reference model (the thing the RTL is checked against)."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "model"))
import mdp  # noqa: E402

CFG = mdp.DEFAULT_CFG


def good_frame(msgs, vlan=None, ihl=5, seq=7, **ipkw):
    pay = mdp.mdp_payload(seq, msgs)
    seg = mdp.udp(5000, CFG["port"], pay)
    return mdp.eth(0x0800, mdp.ipv4(0x0A000001, CFG["ip"], 17, seg, ihl=ihl, **ipkw), vlan)


def test_ip_checksum_known_vector():
    # classic example header from RFC 1071 discussions
    hdr = bytes.fromhex("450000730000400040110000c0a80001c0a800c7")
    assert mdp.ip_checksum(hdr) == 0xB861
    fixed = hdr[:10] + struct.pack(">H", 0xB861) + hdr[12:]
    assert mdp.ones_sum_ok(fixed)


def test_message_lengths():
    assert len(mdp.msg_add(1, ord("B"), 2, b"ACME    ", 3)) == 28
    assert len(mdp.msg_cancel(1, 2)) == 15
    assert len(mdp.msg_trade(1, 2, 3)) == 23


def test_decode_three_types():
    f = good_frame([mdp.msg_add(11, ord("S"), 100, b"ZETA    ", 12345),
                    mdp.msg_cancel(11, 40), mdp.msg_trade(11, 60, 99)])
    out, st = mdp.reference_decode([f])
    assert [m["type"] for m in out] == [0x41, 0x58, 0x45]
    assert out[0]["price"] == 12345 and out[0]["side"] == ord("S")
    assert out[1]["qty"] == 40 and out[2]["match_id"] == 99
    assert [m["idx"] for m in out] == [0, 1, 2] and all(m["seq"] == 7 for m in out)
    assert st["accepted"] == 1 and st["msgs"] == 3


def test_vlan_and_options_and_padding():
    f = good_frame([mdp.msg_cancel(1, 1)], vlan=100, ihl=9)
    out, st = mdp.reference_decode([f])
    assert len(out) == 1 and st["accepted"] == 1
    # small packet: Ethernet padding must not be parsed as messages
    f = good_frame([])
    assert len(f) == 60
    out, st = mdp.reference_decode([f])
    assert out == [] and st["truncated"] == 0 and st["malformed"] == 0


def test_rejects():
    msgs = [mdp.msg_cancel(1, 1)]
    cases = {
        "bad_cksum": good_frame(msgs, bad_cksum=True),
        "fragment": good_frame(msgs, flags_frag=0x2000),
        "not_ipv4": mdp.eth(0x86DD, bytes(60)),
        "runt": bytes(13),
    }
    for want, f in cases.items():
        _, st = mdp.reference_decode([f])
        assert st[want] == 1, want


def test_malformed_and_truncated():
    bad = struct.pack(">HB", 5, 0x41) + bytes(10)
    _, st = mdp.reference_decode([good_frame([mdp.msg_cancel(1, 1), bad])])
    assert st["malformed"] == 1 and st["msgs"] == 1
    f = good_frame([mdp.msg_add(1, 66, 2, b"ACME    ", 3)])
    _, st = mdp.reference_decode([f[:-5]])
    assert st["truncated"] == 1 and st["msgs"] == 0


def test_pcap_roundtrip(tmp_path):
    frames, _ = mdp.gen_frames(3, 200)
    p = tmp_path / "t.pcap"
    mdp.write_pcap(p, frames)
    assert mdp.read_pcap(p) == frames


def test_beats():
    beats = mdp.frames_to_beats([bytes(range(20))])
    assert len(beats) == 3 and beats[-1] == (int.from_bytes(bytes(range(16, 20)), "little"), 0x0F, 1)
    assert beats[0][2] == 0 and beats[0][1] == 0xFF


def test_generator_hits_every_kind():
    _, kinds = mdp.gen_frames(5, 3000)
    assert set(kinds) == {k for k, _ in mdp.KIND_WEIGHTS}
