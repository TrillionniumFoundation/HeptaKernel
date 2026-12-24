# Explicit pinned latest v3 ordinary replay; previous v1/v2 untouched.
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
export ALTERNATE_OUTPUT PREVIOUS_COMBINED_OUTPUT ORIGINAL_MATH_CATALOG OUTPUT
.PHONY: verify
verify:
	python3 -B "$(ROOT)/tools/ordinary_admitted_entry_v3.py"
