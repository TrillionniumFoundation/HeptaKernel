# Explicit source-only bitmap checks. This file is not included by the root Makefile.
.DEFAULT_GOAL := bitmap-source-help
BITMAP_SOURCE_PYTHON ?= python3
BITMAP_SOURCE_ROOT ?= $(CURDIR)
BITMAP_SOURCE_OUTPUT ?=

.PHONY: bitmap-source-help test-linux-bitmap-bitremap-adapter-source test-linux-bitmap-weight-and-source test-linux-bitmap-onto-source-correctness

bitmap-source-help:
	@printf '%s\n' 'Choose an explicit source target and set BITMAP_SOURCE_OUTPUT to a fresh absolute path outside the checkout.' 'Targets: test-linux-bitmap-bitremap-adapter-source test-linux-bitmap-weight-and-source test-linux-bitmap-onto-source-correctness' 'Onto requires the explicit correctness profile; original-performance remains BLOCKED.'

test-linux-bitmap-bitremap-adapter-source:
	@test -n "$(BITMAP_SOURCE_OUTPUT)" || { echo "Set BITMAP_SOURCE_OUTPUT to a fresh absolute directory outside the checkout" >&2; exit 2; }
	"$(BITMAP_SOURCE_PYTHON)" -I -S -B "$(BITMAP_SOURCE_ROOT)/tools/run_linux_bitmap_adapter_source_checks.py" --root "$(BITMAP_SOURCE_ROOT)" --output "$(BITMAP_SOURCE_OUTPUT)"

test-linux-bitmap-weight-and-source:
	@test -n "$(BITMAP_SOURCE_OUTPUT)" || { echo "Set BITMAP_SOURCE_OUTPUT to a fresh absolute directory outside the checkout" >&2; exit 2; }
	"$(BITMAP_SOURCE_PYTHON)" -I -S -B "$(BITMAP_SOURCE_ROOT)/tests/test_linux_bitmap_weight_and_v1.py" --output "$(BITMAP_SOURCE_OUTPUT)"

test-linux-bitmap-onto-source-correctness:
	@test -n "$(BITMAP_SOURCE_OUTPUT)" || { echo "Set BITMAP_SOURCE_OUTPUT to a fresh absolute directory outside the checkout" >&2; exit 2; }
	"$(BITMAP_SOURCE_PYTHON)" -I -S -B "$(BITMAP_SOURCE_ROOT)/tools/run_linux_bitmap_onto_source_checks.py" --root "$(BITMAP_SOURCE_ROOT)" --output "$(BITMAP_SOURCE_OUTPUT)" --profile onto-source-correctness-v1
