# cocotb + Verilator:  make            (clean design)
#                      make BUG=BUG_STRADDLE SEED=2 GAP=30 READY=70
SIM ?= verilator
TOPLEVEL_LANG = verilog
VERILOG_SOURCES = $(abspath ../../rtl/mdp_parser.sv)
TOPLEVEL = mdp_parser
MODULE = test_mdp

ifneq ($(BUG),)
EXTRA_ARGS += -D$(BUG)
endif
EXTRA_ARGS += -Wno-fatal -Wno-WIDTH -Wno-UNUSEDSIGNAL

include $(shell cocotb-config --makefiles)/Makefile.sim
