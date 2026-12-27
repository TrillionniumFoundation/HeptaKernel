# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root using fresh absolute tools/output directories.
PYTHON ?= python3
HIA_BITMAP_COMPLEMENT_TOOLS ?= $(abspath ../heptakernel-complement-tools)
HIA_BITMAP_COMPLEMENT_OUTPUT ?= $(abspath ../heptakernel-complement-native)
.PHONY: restore-linux-bitmap-complement-tools test-native-linux-bitmap-complement replay-native-linux-bitmap-complement test-linux-bitmap-complement-replay

restore-linux-bitmap-complement-tools:
	$(PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(HIA_BITMAP_COMPLEMENT_TOOLS)"

test-native-linux-bitmap-complement:
	$(PYTHON) -I -S -B tests/test_linux_bitmap_complement_v1_native.py --core-compiler "$(HIA_BITMAP_COMPLEMENT_TOOLS)/qualified-tools/core/native-compiler-rebuilt-2" --compiler-directory "$(HIA_BITMAP_COMPLEMENT_TOOLS)/qualified-tools/disjoint" --output "$(HIA_BITMAP_COMPLEMENT_OUTPUT)"

replay-native-linux-bitmap-complement:
	$(PYTHON) -I -S -B tests/test_linux_bitmap_complement_v1_native.py --verify-saved "$(HIA_BITMAP_COMPLEMENT_OUTPUT)"

test-linux-bitmap-complement-replay:
	$(PYTHON) -I -S -B tests/test_linux_bitmap_complement_v1_replay.py --output "$(HIA_BITMAP_COMPLEMENT_OUTPUT)"
