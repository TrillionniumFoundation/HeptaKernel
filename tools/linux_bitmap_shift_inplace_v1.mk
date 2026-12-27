# SPDX-License-Identifier: GPL-2.0-or-later
# Run from the repository root.
PYTHON ?= python3
HIA_SHIFT_INPLACE_TOOLS ?= $(abspath ../heptakernel-shift-inplace-tools)
HIA_SHIFT_INPLACE_OUTPUT ?= $(abspath ../heptakernel-shift-inplace-native)
.PHONY: test-linux-bitmap-shift-inplace-replay restore-linux-bitmap-shift-inplace-tools test-native-linux-bitmap-shift-inplace replay-native-linux-bitmap-shift-inplace
test-linux-bitmap-shift-inplace-replay:
	$(PYTHON) -I -S -B tools/author_linux_bitmap_shift_inplace_v1.py
	$(PYTHON) -I -S -B tests/test_linux_bitmap_shift_inplace_v1_replay.py
restore-linux-bitmap-shift-inplace-tools:
	$(PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(HIA_SHIFT_INPLACE_TOOLS)"
test-native-linux-bitmap-shift-inplace:
	$(PYTHON) -I -S -B tests/test_linux_bitmap_shift_inplace_v1_native.py --core-compiler "$(HIA_SHIFT_INPLACE_TOOLS)/qualified-tools/core/native-compiler-rebuilt-2" --compiler-directory "$(HIA_SHIFT_INPLACE_TOOLS)/qualified-tools/disjoint" --output "$(HIA_SHIFT_INPLACE_OUTPUT)"
replay-native-linux-bitmap-shift-inplace:
	$(PYTHON) -I -S -B tests/test_linux_bitmap_shift_inplace_v1_native.py --verify-saved "$(HIA_SHIFT_INPLACE_OUTPUT)"
	$(PYTHON) -I -S -B tests/test_linux_bitmap_shift_inplace_v1_replay.py --saved "$(HIA_SHIFT_INPLACE_OUTPUT)"
