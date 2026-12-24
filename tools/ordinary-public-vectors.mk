# Explicit offline replay of original numeric test bodies on the clean remote graph.
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
export REPLAY_ROOT UPSTREAM_DIR OUTPUT
.PHONY: verify
verify:
	python3 -B "$(ROOT)/tools/ordinary_public_vectors_entry.py"
