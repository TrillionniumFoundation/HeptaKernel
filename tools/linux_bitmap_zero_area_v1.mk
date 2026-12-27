# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with make -f tools/linux_bitmap_zero_area_v1.mk.
PYTHON ?= python3
HIA_BITMAP_TOOLS ?= $(abspath ../heptakernel-bitmap-tools)
HIA_BITMAP_OUTPUT ?= $(abspath ../heptakernel-bitmap-native)
.PHONY: test-linux-bitmap-zero-area-models restore-linux-bitmap-tools test-native-linux-bitmap-zero-area replay-native-linux-bitmap-zero-area
test-linux-bitmap-zero-area-models:
	$(PYTHON) -I -S -B tools/author_linux_bitmap_zero_area_v1.py --check
	$(PYTHON) -I -S -B tests/test_linux_bitmap_zero_area_v1_models.py
	$(PYTHON) -I -S -B tests/test_pmm_contiguous_catalog_replay.py
restore-linux-bitmap-tools:
	$(PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(HIA_BITMAP_TOOLS)"
test-native-linux-bitmap-zero-area:
	$(PYTHON) -I -S -B tests/test_linux_bitmap_zero_area_v1_native.py --core-compiler "$(HIA_BITMAP_TOOLS)/qualified-tools/core/native-compiler-rebuilt-2" --compiler-directory "$(HIA_BITMAP_TOOLS)/qualified-tools/disjoint" --output "$(HIA_BITMAP_OUTPUT)"
replay-native-linux-bitmap-zero-area:
	$(PYTHON) -I -S -B tests/test_linux_bitmap_zero_area_v1_native.py --verify-saved "$(HIA_BITMAP_OUTPUT)"
