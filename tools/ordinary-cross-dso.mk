# Explicit independent ordinary external provider acceptance. No default target.
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
export PACK_PROOF MATH_PACK MATH_CLOSURE_RECEIPT MATH_SOURCE_ROOT EXTERNAL_FLS_SOURCE CORE_COMPILER UPSTREAM_DIR OUTPUT
.PHONY: verify
verify:
	python3 -B "$(ROOT)/tools/ordinary_cross_dso_entry.py"
