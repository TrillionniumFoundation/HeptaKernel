# Explicit pinned complete ordinary scalar v14 replay, not a production target.
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
export ALTERNATE_OUTPUT PREVIOUS_COMBINED_OUTPUT ORIGINAL_MATH_CATALOG OUTPUT
.PHONY: verify
verify:
	python3 -B "$(ROOT)/tools/ordinary_admitted_entry_v14.py"
