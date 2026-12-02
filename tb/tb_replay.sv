// pcap-replay testbench for Vivado xsim.
//
// scripts/run_regression.py turns a pcap into a beat file (one AXI4-Stream beat per line:
// "<tdata hex> <tkeep hex> <tlast>") and this bench replays it with random input gaps and
// random output back-pressure. It logs every accepted input beat and every output message
// with its cycle number. Python compares the log against the reference decoder, so the
// bench itself has no model in it.
//
// plusargs: STIM=<file> OUT=<file> SEED=<n> GAP=<0..100 % idle cycles on s_axis>
//           READY=<0..100 % cycles m_ready is high> PORT=<udp port> IP=<dst ip, 0 = any>
`timescale 1ns/1ps
module tb_replay;
  logic clk = 1'b0, rst_n = 1'b0;
  always #3.2 clk = ~clk;             // 156.25 MHz (10GbE 64-bit datapath rate)

  logic [15:0] cfg_udp_port;
  logic [31:0] cfg_dst_ip;
  logic [63:0] s_tdata;
  logic [7:0]  s_tkeep;
  logic        s_tlast, s_tvalid, s_tready;
  logic        m_valid, m_ready;
  logic [7:0]  m_type, m_side;
  logic [31:0] m_seq, m_qty, m_price;
  logic [15:0] m_idx;
  logic [63:0] m_order_id, m_symbol, m_match_id;
  logic [31:0] st [14];

  mdp_parser dut (
    .clk, .rst_n, .cfg_udp_port, .cfg_dst_ip,
    .s_tdata, .s_tkeep, .s_tlast, .s_tvalid, .s_tready,
    .m_valid, .m_ready, .m_type, .m_seq, .m_idx, .m_order_id, .m_side, .m_qty, .m_price,
    .m_symbol, .m_match_id,
    .stat_pkts(st[0]), .stat_accepted(st[1]), .stat_runt(st[2]), .stat_not_ipv4(st[3]),
    .stat_bad_hdr(st[4]), .stat_bad_cksum(st[5]), .stat_fragment(st[6]),
    .stat_not_udp(st[7]), .stat_filtered(st[8]), .stat_msgs(st[9]), .stat_unknown(st[10]),
    .stat_bad_len(st[11]), .stat_truncated(st[12]), .stat_malformed(st[13]));

  bind mdp_parser mdp_sva u_sva (.*);

  logic  s_tready_q;                  // beat accepted at the last rising edge
  string stim, outf;
  int    seed, gap, ready_pct, fd_in, fd_out, nbeats, cyc, valid_since;
  logic  have_beat, done_in, hold;
  logic [63:0] nd;
  logic [7:0]  nk;
  int          nl;

  initial begin
    if (!$value$plusargs("STIM=%s", stim)) $fatal(1, "need +STIM=");
    if (!$value$plusargs("OUT=%s", outf)) outf = "replay_out.txt";
    if (!$value$plusargs("SEED=%d", seed)) seed = 1;
    if (!$value$plusargs("GAP=%d", gap)) gap = 0;
    if (!$value$plusargs("READY=%d", ready_pct)) ready_pct = 100;
    if (!$value$plusargs("PORT=%d", cfg_udp_port)) cfg_udp_port = 16'd26400;
    if (!$value$plusargs("IP=%d", cfg_dst_ip)) cfg_dst_ip = 32'hEF010203;
    fd_in  = $fopen(stim, "r");
    fd_out = $fopen(outf, "w");
    if (fd_in == 0 || fd_out == 0) $fatal(1, "cannot open stim/out file");
    $fdisplay(fd_out, "CFG seed=%0d gap=%0d ready=%0d", seed, gap, ready_pct);
  end

  // ---- drive on the falling edge
  task automatic fetch();
    if ($fscanf(fd_in, "%h %h %d\n", nd, nk, nl) == 3) have_beat = 1'b1;
    else begin have_beat = 1'b0; done_in = 1'b1; end
  endtask

  initial begin
    s_tvalid = 0; s_tdata = '0; s_tkeep = '0; s_tlast = 0; m_ready = 0;
    have_beat = 0; done_in = 0; nbeats = 0; cyc = 0; valid_since = -1;
    process::self().srandom(seed);    // seed the driver's random stream
    repeat (4) @(negedge clk);
    rst_n = 1'b1;
    #0 fetch();
    forever begin
      @(negedge clk);
      // a beat that was offered and accepted at the last posedge is gone: fetch the next
      hold = s_tvalid && !s_tready_q;  // AXI: a valid beat stays until it is taken
      if (s_tready_q) fetch();
      if (have_beat && (hold || ($urandom_range(99) >= gap))) begin
        s_tvalid = 1'b1; s_tdata = nd; s_tkeep = nk; s_tlast = nl[0];
      end else begin
        s_tvalid = 1'b0;
      end
      m_ready = ($urandom_range(99) < ready_pct);
    end
  end

  // ---- sample on the rising edge (values of the cycle that is ending)
  always @(posedge clk) begin
    s_tready_q <= s_tvalid && s_tready;
    if (rst_n) begin
      if (s_tvalid && s_tready) begin
        $fdisplay(fd_out, "I %0d %0d", nbeats, cyc);
        nbeats++;
      end
      if (m_valid && valid_since < 0) valid_since = cyc;
      if (m_valid && m_ready) begin
        $fdisplay(fd_out, "O %0d %0d %02x %08x %0d %016x %02x %08x %08x %016x %016x",
                  valid_since, cyc, m_type, m_seq, m_idx, m_order_id, m_side, m_qty, m_price,
                  m_symbol, m_match_id);
        valid_since = -1;
      end
      cyc++;
    end
  end

  // ---- finish: input exhausted, then drain with the same back-pressure for a while
  initial begin
    wait (done_in === 1'b1);
    repeat (200) @(posedge clk);
    $fdisplay(fd_out, "S pkts %0d", st[0]);
    $fdisplay(fd_out, "S accepted %0d", st[1]);
    $fdisplay(fd_out, "S runt %0d", st[2]);
    $fdisplay(fd_out, "S not_ipv4 %0d", st[3]);
    $fdisplay(fd_out, "S bad_hdr %0d", st[4]);
    $fdisplay(fd_out, "S bad_cksum %0d", st[5]);
    $fdisplay(fd_out, "S fragment %0d", st[6]);
    $fdisplay(fd_out, "S not_udp %0d", st[7]);
    $fdisplay(fd_out, "S filtered %0d", st[8]);
    $fdisplay(fd_out, "S msgs %0d", st[9]);
    $fdisplay(fd_out, "S unknown %0d", st[10]);
    $fdisplay(fd_out, "S bad_len %0d", st[11]);
    $fdisplay(fd_out, "S truncated %0d", st[12]);
    $fdisplay(fd_out, "S malformed %0d", st[13]);
    $fdisplay(fd_out, "S sva_fail %0d", mdp_sva_pkg::sva_fail);
    $fdisplay(fd_out, "S cycles %0d", cyc);
    $fdisplay(fd_out, "END");
    $fclose(fd_out);
    $display("REPLAY_DONE beats=%0d cycles=%0d sva_fail=%0d", nbeats, cyc, mdp_sva_pkg::sva_fail);
    $finish;
  end
endmodule
