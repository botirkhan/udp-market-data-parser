// Cut-through Ethernet / IPv4 / UDP parser and MDP-lite market-data decoder
// on a 64-bit AXI4-Stream bus.
//
//   s_axis -> [d1: header store, UDP fields, checksum partial sums]
//          -> [d2: classify, payload byte window]
//          -> [message assembler] -> m_* (at most one decoded message per beat)
//
// Nothing is buffered per packet. Header fields are captured as each beat arrives and a
// message is emitted on the beat that carries its last byte, before the rest of the packet
// has arrived. The IPv4 header checksum is accumulated beat by beat and is known before any
// payload byte is used (the IP header always ends at least one beat before the payload).
//
// Latency: a beat presented on s_axis in cycle t gives a message on m_* in cycle t+3
// (three register stages: d1, d2, output).
//
// Back-pressure: one global enable. s_tready = !m_valid || m_ready.
//
// Assumptions: the MAC has already stripped and checked the FCS. tkeep is all ones except on
// the tlast beat, where it is contiguous from bit 0. Byte i of a beat is tdata[8i+7:8i].
// Counters are updated one cycle after the event (pipelined increments).
//
// BUG_* defines inject bugs for mutation testing (see scripts/run_regression.py).
module mdp_parser #(
  parameter int MAX_MSG_LEN = 1024,
  parameter int MIN_MSG_LEN = 11      // type and length bytes always precede the last beat
) (
  input  logic        clk,
  input  logic        rst_n,          // synchronous, active low
  input  logic [15:0] cfg_udp_port,
  input  logic [31:0] cfg_dst_ip,     // 0 = accept any destination IP

  input  logic [63:0] s_tdata,
  input  logic [7:0]  s_tkeep,
  input  logic        s_tlast,
  input  logic        s_tvalid,
  output logic        s_tready,

  output logic        m_valid,
  input  logic        m_ready,
  output logic [7:0]  m_type,         // 'A' add, 'X' cancel, 'E' trade
  output logic [31:0] m_seq,          // packet sequence number
  output logic [15:0] m_idx,          // message index inside the packet
  output logic [63:0] m_order_id,
  output logic [7:0]  m_side,
  output logic [31:0] m_qty,
  output logic [31:0] m_price,
  output logic [63:0] m_symbol,
  output logic [63:0] m_match_id,

  output logic [31:0] stat_pkts,
  output logic [31:0] stat_accepted,
  output logic [31:0] stat_runt,
  output logic [31:0] stat_not_ipv4,
  output logic [31:0] stat_bad_hdr,
  output logic [31:0] stat_bad_cksum,
  output logic [31:0] stat_fragment,
  output logic [31:0] stat_not_udp,
  output logic [31:0] stat_filtered,
  output logic [31:0] stat_msgs,
  output logic [31:0] stat_unknown,
  output logic [31:0] stat_bad_len,
  output logic [31:0] stat_truncated,
  output logic [31:0] stat_malformed
);

  // classification codes (same as model/mdp.py)
  localparam logic [3:0] C_ACCEPT = 4'd0, C_RUNT = 4'd1, C_NOT_IPV4 = 4'd2, C_BAD_HDR = 4'd3,
                         C_BAD_CKSUM = 4'd4, C_FRAG = 4'd5, C_NOT_UDP = 4'd6,
                         C_FILTERED = 4'd7, C_NONE = 4'd15;
  localparam int HDR_BYTES = 40;      // fixed IP fields end at byte 37 (VLAN: 18 + 20)
  localparam int HDR_BEATS = 5;
  localparam int BUF = 28;            // longest known message ('A')

  // -------------------------------------------------------------------------------- flow
  logic adv;
`ifdef BUG_BACKPRESSURE
  assign adv = 1'b1;                  // ignores m_ready: messages get overwritten
`else
  assign adv = !m_valid || m_ready;
`endif
  assign s_tready = adv;

  // -------------------------------------------------------------------------------- header store
  logic [10:0] k0;                    // beat index of the beat on s_axis
  logic [7:0]  hdr [HDR_BYTES];

  always_ff @(posedge clk)
    if (adv && s_tvalid && k0 < 11'(HDR_BEATS))
      for (int i = 0; i < 8; i++) hdr[8 * k0 + i] <= s_tdata[8 * i +: 8];

  // IP-level fields straight from the header store (positions depend only on the VLAN tag)
  logic        vlan;
  logic [15:0] etype, totlen;
  /* verilator lint_off UNUSEDSIGNAL */
  logic [15:0] fragw;                 // [15:14] = reserved/DF flags, not needed
  /* verilator lint_on UNUSEDSIGNAL */
  logic [7:0]  verihl, proto;
  logic [3:0]  ver, ihl, ihl_u;
  logic [31:0] dip;
  logic [7:0]  ib;                    // IPv4 header start: 14 or 18

  function automatic logic [7:0] ipb(input logic v, input int x);
    return v ? hdr[18 + x] : hdr[14 + x];
  endfunction

  always_comb begin
`ifdef BUG_VLAN_IGNORED
    vlan   = 1'b0;
`else
    vlan   = {hdr[12], hdr[13]} == 16'h8100;
`endif
    etype  = vlan ? {hdr[16], hdr[17]} : {hdr[12], hdr[13]};
    ib     = vlan ? 8'd18 : 8'd14;
    verihl = ipb(vlan, 0);
    ver    = verihl[7:4];
    ihl    = verihl[3:0];
    totlen = {ipb(vlan, 2), ipb(vlan, 3)};
    fragw  = {ipb(vlan, 6), ipb(vlan, 7)};
    proto  = ipb(vlan, 9);
    dip    = {ipb(vlan, 16), ipb(vlan, 17), ipb(vlan, 18), ipb(vlan, 19)};
`ifdef BUG_IHL_FIXED
    ihl_u  = 4'd5;                    // ignores IPv4 options when locating the UDP header
`else
    ihl_u  = (ihl < 4'd5) ? 4'd5 : ihl;
`endif
  end

  // UDP header start u = ib + 4*IHL (34..78) and IP header end, registered from the store.
  // IHL is in beat 1 or 2; u is first used for beat 4 (u + 2 >= 36), so the extra cycle is free.
  logic [7:0]  u_r;
  logic [16:0] p_start_r;
  logic [5:0]  ihl4_r;
  logic [15:0] totlen_r;
  logic        hdr_ok_r;              // IP-level checks; valid once beat 4 is stored
  always_ff @(posedge clk) begin
    u_r       <= ib + {2'b0, ihl_u, 2'b0};
    p_start_r <= 17'(ib) + 17'({ihl_u, 2'b0}) + 17'd8;
    ihl4_r    <= {ihl, 2'b0};
    totlen_r  <= totlen;
    hdr_ok_r  <= etype == 16'h0800 && ver == 4'd4 && ihl >= 4'd5 &&
`ifndef BUG_FRAG_ACCEPT
                 !(fragw[13] || fragw[12:0] != 13'd0) &&
`endif
                 proto == 8'd17 && (cfg_dst_ip == 32'd0 || dip == cfg_dst_ip);
  end

  // -------------------------------------------------------------------------------- stage d1
  // Captured as the beat is accepted: beat, byte count, UDP fields, checksum partial sum.
  // u is 2 mod 4, so dst port (u+2, lane 0/4) and length (u+4, lane 2/6) never straddle beats.
  logic        d1_v, d1_last, d1_first;
  logic [63:0] d1_dat;
  logic [10:0] d1_k;
  logic [15:0] d1_navail;             // bytes of this frame up to and including this beat
  logic [15:0] dport_r;
  logic        ulen_bad_r, ulen_gt8_r;
  logic [2:0]  pend_lo_r, d1_hi_last;
  logic [16:0] p_end_r;               // u + UDP length: first byte after the UDP payload

  /* verilator lint_off UNUSEDSIGNAL */
  logic [7:0]  a_port, a_len;         // byte offsets: only beat [7:3] and lane bit [2] used
  /* verilator lint_on UNUSEDSIGNAL */
  logic [15:0] in_port, in_len;
  logic [3:0]  nkeep0;
  always_comb begin
    a_port  = u_r + 8'd2;
    a_len   = u_r + 8'd4;
    in_port = a_port[2] ? {s_tdata[39:32], s_tdata[47:40]} : {s_tdata[7:0], s_tdata[15:8]};
    in_len  = a_len[2]  ? {s_tdata[55:48], s_tdata[63:56]} : {s_tdata[23:16], s_tdata[31:24]};
    nkeep0  = '0;
    for (int i = 0; i < 8; i++) nkeep0 = nkeep0 + 4'(s_tkeep[i]);
  end

  always_ff @(posedge clk) begin
    if (!rst_n) begin
      d1_v <= 1'b0;
      k0   <= '0;
    end else if (adv) begin
      d1_v <= s_tvalid;
      if (s_tvalid) begin
        d1_dat    <= s_tdata;
        d1_last   <= s_tlast;
        d1_first  <= k0 == 11'd0;
        d1_k      <= k0;
        d1_navail <= {2'b0, k0, 3'b0} + 16'(nkeep0);
        d1_hi_last <= 3'(nkeep0 - 4'd1);
        k0        <= s_tlast ? 11'd0 : (k0 == 11'h7ff ? k0 : k0 + 11'd1);
        if (k0 == 11'(a_port[7:3])) dport_r <= in_port;
        if (k0 == 11'(a_len[7:3])) begin
          p_end_r    <= 17'(u_r) + 17'(in_len);
          pend_lo_r  <= 3'(u_r) + 3'(in_len) - 3'd1;      // lane of the last payload byte
          ulen_gt8_r <= in_len > 16'd8;
          ulen_bad_r <= in_len < 16'd8 || 17'(in_len) + 17'(ihl4_r) > 17'(totlen_r);
        end
      end
    end
  end

  // IPv4 header checksum, accumulated one beat at a time:
  //   s_axis: sum the beat's (up to) 4 IP-header words -> psum_r (registered with d1)
  //   d1:     add psum_r into a plain (unfolded) 21-bit sum, cks_acc
  // The ones-complement fold and the == 0xFFFF test happen one stage later, which is still
  // in time: with d1 holding beat k, cks_acc covers beats 0..k-1, and the IP header always
  // ends at least one beat before the first payload byte.
  logic [17:0] psum0, psum_r;
  logic        vlan0;
  logic [3:0]  wmask_r;               // word i of beat k0 is before the IP header end
  logic        kz_r, k1_r, k2_r;      // k0 == 0 / 1 / 2
  logic        vlan_in, vlan_cap;     // 802.1Q tag in bytes 12-13 (lanes 4-5 of beat 1)
  assign vlan_in = {s_tdata[39:32], s_tdata[47:40]} == 16'h8100;
  logic [7:0]  ip_end_c;
  logic [10:0] kn;
  assign ip_end_c = ib + {2'b0, ihl, 2'b0};
  assign kn = s_tlast ? 11'd0 : k0 + 11'd1;
  always_ff @(posedge clk) begin
    if (!rst_n) begin
      wmask_r <= '1;
      {kz_r, k1_r, k2_r} <= 3'b100;
    end else if (adv && s_tvalid) begin
      for (int i = 0; i < 4; i++)
        wmask_r[i] <= kn < 11'd4 || (kn < 11'd10 && {kn[4:0], 3'b0} + 8'(2 * i) < ip_end_c);
      {kz_r, k1_r, k2_r} <= {kn == 11'd0, kn == 11'd1, kn == 11'd2};
      if (k1_r) vlan_cap <= vlan_in;
    end
  end
  logic [20:0] cks_acc;
  logic        ck_ok_d1, ck_ok_d2;

  function automatic logic ones_ok(input logic [20:0] t);
    logic [16:0] f1;
    logic [15:0] f2;
    f1 = 17'(t[15:0]) + 17'(t[20:16]);              // end-around carry, twice
    f2 = f1[15:0] + 16'(f1[16]);
    return f2 == 16'hffff;
  endfunction

  always_comb begin
    logic [15:0] w [4];
    vlan0 = k1_r ? vlan_in : vlan_cap;     // beat 1: from the bus; later: captured flag
`ifdef BUG_VLAN_IGNORED
    vlan0 = 1'b0;
`endif
    // lower bound (IP header starts at 14 or 18): only beats 0..2 are affected
    // upper bound (IP header end): wmask_r, precomputed for this beat one beat earlier
    for (int i = 0; i < 4; i++) begin
      w[i] = '0;
      if (wmask_r[i] && !kz_r && (!k1_r || (i == 3 && !vlan0)) && (!k2_r || i != 0 || !vlan0))
        w[i] = {s_tdata[16 * i +: 8], s_tdata[16 * i + 8 +: 8]};
    end
    psum0 = (18'(w[0]) + 18'(w[1])) + (18'(w[2]) + 18'(w[3]));
  end

  always_ff @(posedge clk)
    if (adv && s_tvalid) psum_r <= psum0;

  always_ff @(posedge clk)
    if (adv && d1_v) cks_acc <= (d1_first ? 21'd0 : cks_acc) + 21'(psum_r);
`ifdef BUG_NO_CKSUM
  assign ck_ok_d1 = 1'b1;               // covers beats 0..k-1 (k = beat in d1)
  assign ck_ok_d2 = 1'b1;               // covers beats 0..k   (k = beat in d2)
`else
  assign ck_ok_d1 = ones_ok(cks_acc);
  assign ck_ok_d2 = ones_ok(cks_acc);
`endif

  // -------------------------------------------------------------------------------- classify (d1)
  // Payload acceptance does not depend on the byte count: a non-empty payload window implies
  // every header byte has arrived, so field checks can run on whatever is captured so far.
  logic [3:0]  code_pre, code_post;
  logic [15:0] base8;
  logic [16:0] p_start;
  logic        fields_ok, pay1, ulen_bad, frag;
  logic [2:0]  lo1, hi1;

  always_comb begin
    base8    = {2'b0, d1_k, 3'b0};
    p_start  = p_start_r;
    ulen_bad = ulen_bad_r;
`ifdef BUG_FRAG_ACCEPT
    frag     = 1'b0;
`else
    frag     = fragw[13] || fragw[12:0] != 13'd0;
`endif

    // full classification (only its value on the tlast beat is used, in d2)
    if      (d1_navail < 16'd14)                          code_pre = C_RUNT;
    else if (vlan && d1_navail < 16'd18)                  code_pre = C_RUNT;
    else if (etype != 16'h0800)                           code_pre = C_NOT_IPV4;
    else if (d1_navail < 16'(ib) + 16'd20)                code_pre = C_RUNT;
    else if (ver != 4'd4)                                 code_pre = C_NOT_IPV4;
    else if (ihl < 4'd5)                                  code_pre = C_BAD_HDR;
    else if (d1_navail < 16'(ib) + {10'b0, ihl, 2'b0})    code_pre = C_RUNT;
    else                                                  code_pre = C_NONE;

    if      (frag)                                        code_post = C_FRAG;
    else if (proto != 8'd17)                              code_post = C_NOT_UDP;
    else if (17'(d1_navail) < p_start)                    code_post = C_RUNT;
    else if (ulen_bad)                                    code_post = C_BAD_HDR;
    else if (dport_r != cfg_udp_port || (cfg_dst_ip != 32'd0 && dip != cfg_dst_ip))
                                                          code_post = C_FILTERED;
    else                                                  code_post = C_ACCEPT;

    // payload bytes [p_start, p_end) that fall in this beat
    fields_ok = hdr_ok_r && !ulen_bad && dport_r == cfg_udp_port;
    // independent compares instead of min/max arithmetic
`ifdef BUG_PADDING
    pay1   = fields_ok && p_start < 17'(d1_navail);   // ignores UDP length: padding parsed
    hi1    = d1_hi_last;
`else
    pay1   = fields_ok && ulen_gt8_r && p_start < 17'(d1_navail) && p_end_r > 17'(base8);
    hi1    = (p_end_r < 17'(d1_navail)) ? pend_lo_r : d1_hi_last;
`endif
    lo1    = (p_start > 17'(base8)) ? p_start[2:0] : 3'd0;
  end

  // -------------------------------------------------------------------------------- stage d2
  logic        d2_v, d2_last, d2_pay, d2_ck;
  logic [63:0] d2_dat;
  logic [2:0]  d2_lo;
  /* verilator lint_off UNUSEDSIGNAL */
  logic [2:0]  d2_hi;                 // read only by the SVA checker (payload window)
  /* verilator lint_on UNUSEDSIGNAL */
  logic [3:0]  d2_nb;
  logic [3:0]  d2_pre, d2_post;

  always_ff @(posedge clk) begin
    if (!rst_n) d2_v <= 1'b0;
    else if (adv) begin
      d2_v <= d1_v;
      if (d1_v) begin
        d2_dat  <= d1_dat;
        d2_last <= d1_last;
        d2_pay  <= pay1;
        d2_ck   <= ck_ok_d1;              // IP header checksum, beats before this one
        d2_lo   <= lo1;
        d2_hi   <= hi1;
        d2_nb   <= 4'(hi1) - 4'(lo1) + 4'd1;
        d2_pre  <= code_pre;
        d2_post <= code_post;
      end
    end
  end

  // -------------------------------------------------------------------------------- message assembler
  // State per packet: in the 6-byte packet header (in_hdr) or in a message. 'known' means the
  // current message's length is known, and rem_r is then the number of its bytes still to come.
  logic        in_hdr, known, abort;
  logic [10:0] mpos;                  // bytes of the current message (or packet header) so far
  logic [10:0] rem_r;
  logic [7:0]  mbuf [BUF];
  logic [15:0] idx_r;
  logic [31:0] seq_r;

  logic [7:0]  db [8];
  logic [7:0]  mg [BUF];              // current message: stored bytes + bytes of this beat
  logic [7:0]  nxt [8];               // bytes after the completing message, realigned to 0
  logic [2:0]  sidx, e_off;
  logic [3:0]  r_left;
  logic [15:0] cur_len, nxt_len, st_len;
  logic        pay, complete, len_now, len_bad, nxt_bad, is_emit, is_unknown, is_badlen;

  function automatic logic len_invalid(input logic [15:0] l);
    return (l < 16'(MIN_MSG_LEN)) || (l > 16'(MAX_MSG_LEN));
  endfunction
  function automatic logic [15:0] known_len(input logic [7:0] t);
    case (t)
      8'h41:   return 16'd28;
      8'h58:   return 16'd15;
      8'h45:   return 16'd23;
      default: return 16'd0;
    endcase
  endfunction

  always_comb begin
    for (int i = 0; i < 8; i++) db[i] = d2_dat[8 * i +: 8];
    pay = d2_pay && d2_ck;

    for (int j = 0; j < BUF; j++) begin
`ifdef BUG_STRADDLE
      if (11'(j) <= mpos && mpos != 0)
`else
      if (11'(j) < mpos)
`endif
        mg[j] = mbuf[j];
      else begin
        sidx  = d2_lo + 3'(j) - mpos[2:0];
        mg[j] = db[sidx];
      end
    end

    // completion uses only registers: rem_r is valid once the length is known
    complete = pay && !abort && known && (rem_r <= 11'(d2_nb));
    e_off    = d2_lo + rem_r[2:0] - 3'd1;
    r_left   = d2_nb - 4'(rem_r);
    for (int j = 0; j < 8; j++) begin
      sidx   = e_off + 3'd1 + 3'(j);
      nxt[j] = db[sidx];
    end
    nxt_len = {nxt[0], nxt[1]};
`ifdef BUG_NEXT_LEN
    nxt_bad = 1'b0;
`else
    nxt_bad = complete && (r_left >= 4'd2) && len_invalid(nxt_len);
`endif

    // length of a message whose first bytes arrive in this beat (not completing)
    // length still unknown => mpos is 0 or 1: a 2-way choice instead of the general mux
    cur_len = mpos[0] ? {mbuf[0], db[d2_lo]} : {db[d2_lo], db[3'(d2_lo + 3'd1)]};
    len_now = pay && !abort && !known && (12'(mpos) + 12'(d2_nb) >= 12'd2);
    len_bad = len_now && len_invalid(cur_len);

    // the completing message's type/length bytes are already stored (length >= 11)
    st_len     = {mbuf[0], mbuf[1]};
    is_emit    = complete && !in_hdr && known_len(mbuf[2]) == st_len;
    is_unknown = complete && !in_hdr && known_len(mbuf[2]) == 16'd0;
    is_badlen  = complete && !in_hdr && !is_emit && !is_unknown;

  end

  logic [4:0]  nb_off;
  assign nb_off = 5'(d2_nb) + 5'(mpos[0]);
  logic        in_hdr_n, known_n, abort_n;
  logic [10:0] mpos_n, rem_n;
  always_comb begin
    in_hdr_n = in_hdr;
    known_n  = known;
    abort_n  = abort;
    mpos_n   = mpos;
    rem_n    = rem_r;
    if (pay && !abort) begin
      if (complete) begin
        in_hdr_n = 1'b0;
        mpos_n   = 11'(r_left);
        known_n  = r_left >= 4'd2;
        rem_n    = 11'(nxt_len) - 11'(r_left);
        if (nxt_bad) abort_n = 1'b1;
      end else begin
        mpos_n = mpos + 11'(d2_nb);
        if (known)        rem_n = rem_r - 11'(d2_nb);
        else if (len_now) begin
          known_n = 1'b1;
          rem_n   = 11'(cur_len) - {6'b0, nb_off};
          if (len_bad) abort_n = 1'b1;
        end
      end
    end
  end

  // counter increments, applied one cycle later
  logic       inc_unknown, inc_badlen, inc_malformed, inc_msg, inc_pkt;
  logic [3:0] inc_pre, inc_post, final_code;
  logic       inc_ck, inc_left;

  always_ff @(posedge clk) begin
    if (!rst_n) begin
      in_hdr  <= 1'b1;
      known   <= 1'b1;
      rem_r   <= 11'd6;
      abort   <= 1'b0;
      mpos    <= '0;
      idx_r   <= '0;
      seq_r   <= '0;
      m_valid <= 1'b0;
      {inc_unknown, inc_badlen, inc_malformed, inc_msg, inc_pkt} <= '0;
    end else begin
      {inc_unknown, inc_badlen, inc_malformed, inc_msg, inc_pkt} <= '0;
      if (adv) begin
        m_valid <= 1'b0;
        if (d2_v) begin
          in_hdr <= in_hdr_n;
          known  <= known_n;
          abort  <= abort_n;
          mpos   <= mpos_n;
          rem_r  <= rem_n;
          if (pay && !abort) begin
            if (complete) begin
              for (int j = 0; j < 8; j++) mbuf[j] <= nxt[j];
              if (in_hdr) seq_r <= {mg[0], mg[1], mg[2], mg[3]};
              else        idx_r <= idx_r + 16'd1;
            end else
              for (int j = 0; j < BUF; j++) mbuf[j] <= mg[j];
          end
          inc_malformed <= len_bad || nxt_bad;
          inc_unknown   <= is_unknown;
          inc_badlen    <= is_badlen;
          inc_msg       <= is_emit;

          if (is_emit) begin
            m_valid    <= 1'b1;
            m_type     <= mg[2];
            m_seq      <= seq_r;
            m_idx      <= idx_r;
            m_order_id <= {mg[3], mg[4], mg[5], mg[6], mg[7], mg[8], mg[9], mg[10]};
            m_side     <= '0;
            m_qty      <= {mg[11], mg[12], mg[13], mg[14]};
            m_price    <= '0;
            m_symbol   <= '0;
            m_match_id <= '0;
            if (mbuf[2] == 8'h41) begin
              m_side   <= mg[11];
              m_qty    <= {mg[12], mg[13], mg[14], mg[15]};
              m_symbol <= {mg[16], mg[17], mg[18], mg[19], mg[20], mg[21], mg[22], mg[23]};
              m_price  <= {mg[24], mg[25], mg[26], mg[27]};
            end else if (mbuf[2] == 8'h45)
              m_match_id <= {mg[15], mg[16], mg[17], mg[18], mg[19], mg[20], mg[21], mg[22]};
          end

          // end of frame: classification, truncation, reset message state
          if (d2_last) begin
            inc_pkt   <= 1'b1;
            inc_pre   <= d2_pre;
            inc_post  <= d2_post;
            inc_ck    <= ck_ok_d2;
            inc_left  <= !abort_n && mpos_n != 11'd0;   // bytes of an unfinished message
            in_hdr    <= 1'b1;
            known     <= 1'b1;
            rem_r     <= 11'd6;
            abort     <= 1'b0;
            mpos      <= '0;
            idx_r     <= '0;
          end
        end
      end
    end
  end

  always_comb
    if (inc_pre != C_NONE) final_code = inc_pre;
    else if (!inc_ck)      final_code = C_BAD_CKSUM;
    else                   final_code = inc_post;

  always_ff @(posedge clk) begin
    if (!rst_n) begin
      {stat_pkts, stat_accepted, stat_runt, stat_not_ipv4, stat_bad_hdr, stat_bad_cksum,
       stat_fragment, stat_not_udp, stat_filtered, stat_msgs, stat_unknown, stat_bad_len,
       stat_truncated, stat_malformed} <= '0;
    end else begin
      if (inc_msg)       stat_msgs      <= stat_msgs + 1;
      if (inc_unknown)   stat_unknown   <= stat_unknown + 1;
      if (inc_badlen)    stat_bad_len   <= stat_bad_len + 1;
      if (inc_malformed) stat_malformed <= stat_malformed + 1;
      if (inc_pkt && final_code == C_ACCEPT && inc_left) stat_truncated <= stat_truncated + 1;
      if (inc_pkt) begin
        stat_pkts <= stat_pkts + 1;
        case (final_code)
          C_ACCEPT:    stat_accepted  <= stat_accepted + 1;
          C_RUNT:      stat_runt      <= stat_runt + 1;
          C_NOT_IPV4:  stat_not_ipv4  <= stat_not_ipv4 + 1;
          C_BAD_HDR:   stat_bad_hdr   <= stat_bad_hdr + 1;
          C_BAD_CKSUM: stat_bad_cksum <= stat_bad_cksum + 1;
          C_FRAG:      stat_fragment  <= stat_fragment + 1;
          C_NOT_UDP:   stat_not_udp   <= stat_not_udp + 1;
          default:     stat_filtered  <= stat_filtered + 1;
        endcase
      end
    end
  end

endmodule
