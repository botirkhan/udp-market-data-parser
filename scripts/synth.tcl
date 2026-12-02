# Out-of-context synth + place + route of mdp_parser on Artix-7 (Nexys A7 part).
#   vivado -mode batch -source scripts/synth.tcl -tclargs <period_ns> <out_dir>
set period [lindex $argv 0]
set out    [lindex $argv 1]
set root   [file normalize [file dirname [info script]]/..]
file mkdir $out

read_verilog -sv $root/rtl/mdp_parser.sv
synth_design -top mdp_parser -part xc7a100tcsg324-1 -mode out_of_context
create_clock -name clk -period $period [get_ports clk]
opt_design
place_design
phys_opt_design
route_design

report_utilization       -file $out/utilization.rpt
report_timing_summary    -file $out/timing_summary.rpt -max_paths 5
report_timing -max_paths 1 -nworst 1 -file $out/critical_path.rpt

set wns [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
set lut [llength [get_cells -hier -filter {PRIMITIVE_GROUP == LUT}]]
set ff  [llength [get_cells -hier -filter {PRIMITIVE_GROUP == FLOP_LATCH}]]
set crit [get_timing_paths -max_paths 1 -setup]
set lvls [get_property LOGIC_LEVELS $crit]
set fp [open $out/summary.txt w]
puts $fp "period_ns $period"
puts $fp "wns_ns $wns"
puts $fp "luts $lut"
puts $fp "ffs $ff"
puts $fp "logic_levels $lvls"
puts $fp "startpoint [get_property STARTPOINT_PIN $crit]"
puts $fp "endpoint [get_property ENDPOINT_PIN $crit]"
close $fp
