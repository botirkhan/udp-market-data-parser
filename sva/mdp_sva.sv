// SVA checker for mdp_parser, bound into the design in the xsim testbench.
// Failures are counted in mdp_sva_pkg::sva_fail (the regression requires 0) and the first
// 20 are printed.
package mdp_sva_pkg;
  int sva_fail = 0;
  function automatic void fail(string name);
    sva_fail++;
    if (sva_fail <= 20) $display("MDP_SVA FAIL %s @%0t", name, $time);
  endfunction
endpackage

module mdp_sva (
  input logic        clk, rst_n,
  input logic        s_tvalid, s_tready, s_tlast,
  input logic        m_valid, m_ready,
  input logic [7:0]  m_type,
  input logic [31:0] m_seq, m_qty, m_price,
  input logic [15:0] m_idx,
  input logic [63:0] m_order_id, m_symbol, m_match_id,
  input logic        d2_v, d2_pay, in_hdr, abort,
  input logic [2:0]  d2_lo, d2_hi,
  input logic [10:0] mpos
);
  import mdp_sva_pkg::*;

  // A1: output held stable while back-pressured
  a_out_stable: assert property (@(posedge clk) disable iff (!rst_n)
      m_valid && !m_ready |=> m_valid && $stable({m_type, m_seq, m_idx, m_order_id, m_qty,
                                                  m_price, m_symbol, m_match_id}))
    else fail("A1 output changed while m_valid && !m_ready");

  // A2: s_tready follows the documented rule
  a_ready_rule: assert property (@(posedge clk) disable iff (!rst_n)
      s_tready == (!m_valid || m_ready))
    else fail("A2 s_tready != !m_valid || m_ready");

  // A3: only known message types come out
  a_type: assert property (@(posedge clk) disable iff (!rst_n)
      m_valid |-> m_type inside {8'h41, 8'h58, 8'h45})
    else fail("A3 unknown m_type on output");

  // A4: no X/Z on handshake outputs after reset
  a_known: assert property (@(posedge clk) disable iff (!rst_n)
      !$isunknown({m_valid, s_tready}))
    else fail("A4 X on m_valid/s_tready");

  // A5: payload byte window is well formed (lo <= hi)
  a_window: assert property (@(posedge clk) disable iff (!rst_n)
      d2_v && d2_pay |-> d2_lo <= d2_hi)
    else fail("A5 payload window lo > hi");

  // A6: message position never reaches the maximum message length
  a_mpos: assert property (@(posedge clk) disable iff (!rst_n)
      mpos < 11'd1024)
    else fail("A6 mpos out of range");

  // A7: while still in the 6-byte packet header, position stays below 6
  a_hdrpos: assert property (@(posedge clk) disable iff (!rst_n)
      in_hdr |-> mpos < 11'd6)
    else fail("A7 packet-header position >= 6");

endmodule
