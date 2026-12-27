# SPDX-License-Identifier: GPL-2.0-only
# Run from the repository root. Use fresh output directories outside the tree.
PYTHON ?= python3
HIA_BITMAP_CALLER_TOOLS ?= $(abspath ../heptakernel-bitmap-pmm-caller-tools)
HIA_BITMAP_CALLER_OUTPUT ?= $(abspath ../heptakernel-bitmap-pmm-callers-native)
HIA_BITMAP_CALLER_RECEIPTS ?= $(abspath ../heptakernel-bitmap-pmm-callers-replay)
.DEFAULT_GOAL := test-bitmap-pmm-callers
.PHONY: restore-bitmap-pmm-caller-tools test-native-bitmap-pmm-callers replay-native-bitmap-pmm-callers test-bitmap-pmm-callers

restore-bitmap-pmm-caller-tools:
	$(PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(HIA_BITMAP_CALLER_TOOLS)"

test-native-bitmap-pmm-callers:
	$(PYTHON) -I -S -B tests/test_disk_init_bitmap_pmm_callers_v2_native.py --core-compiler "$(HIA_BITMAP_CALLER_TOOLS)/qualified-tools/core/native-compiler-rebuilt-2" --views-compiler-directory "$(HIA_BITMAP_CALLER_TOOLS)/qualified-tools/views" --disjoint-compiler-directory "$(HIA_BITMAP_CALLER_TOOLS)/qualified-tools/disjoint" --output "$(HIA_BITMAP_CALLER_OUTPUT)"

replay-native-bitmap-pmm-callers:
	mkdir -p "$(HIA_BITMAP_CALLER_RECEIPTS)"
	$(PYTHON) -I -S -B tests/test_disk_init_bitmap_pmm_callers_v2_native.py --verify-saved "$(HIA_BITMAP_CALLER_OUTPUT)" --receipt "$(HIA_BITMAP_CALLER_RECEIPTS)/saved-replay.json"
	$(PYTHON) -I -S -B tests/test_disk_init_bitmap_pmm_callers_v2_native.py --check-replay "$(HIA_BITMAP_CALLER_OUTPUT)" --receipt "$(HIA_BITMAP_CALLER_RECEIPTS)/replay-controls.json"
	$(PYTHON) -I -S -B tests/disk_init_bitmap_pmm_callers_v2_qualification.py --saved "$(HIA_BITMAP_CALLER_OUTPUT)" --output "$(HIA_BITMAP_CALLER_RECEIPTS)/qualification.json"

# Preserve restore/build/replay ordering even under make -j.
test-bitmap-pmm-callers:
	$(MAKE) --no-print-directory -f tools/disk_init_bitmap_pmm_callers_v2.mk restore-bitmap-pmm-caller-tools
	$(MAKE) --no-print-directory -f tools/disk_init_bitmap_pmm_callers_v2.mk test-native-bitmap-pmm-callers
	$(MAKE) --no-print-directory -f tools/disk_init_bitmap_pmm_callers_v2.mk replay-native-bitmap-pmm-callers
