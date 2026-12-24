# Explicit standalone ordinary numerical proof/receipt review.
# Never included by the default kernel or production make entry.
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
export CORE_COMPILER DISJOINT_DIR OUTPUT
.PHONY: verify review
verify:
	python3 -B "$(ROOT)/tools/ordinary_scalar_pack_entry.py" run
review:
	python3 -B "$(ROOT)/tools/ordinary_scalar_pack_entry.py" review
