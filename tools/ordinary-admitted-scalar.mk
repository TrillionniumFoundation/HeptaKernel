# Explicit ordinary admitted consumer replay; no production or default build change.
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
export ALTERNATE_OUTPUT PREVIOUS_COMBINED_OUTPUT ORIGINAL_MATH_CATALOG OUTPUT
.PHONY: verify
verify:
	python3 -B "$(ROOT)/tools/ordinary_admitted_entry.py"
