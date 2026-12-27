# SPDX-License-Identifier: GPL-2.0-or-later
# Run from the repository root with make -f tools/linux_bitmap_shift_v1.mk.
PYTHON ?= python3
HIA_SHIFT_TOOLS ?= $(abspath ../heptakernel-shift-tools)
HIA_SHIFT_OUTPUT ?= $(abspath ../heptakernel-shift-native)
.PHONY: test-linux-bitmap-shift-replay restore-linux-bitmap-shift-tools test-native-linux-bitmap-shift replay-native-linux-bitmap-shift
test-linux-bitmap-shift-replay:
	$(PYTHON) -I -S -B tests/test_linux_bitmap_shift_v1_replay.py
restore-linux-bitmap-shift-tools:
	$(PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(HIA_SHIFT_TOOLS)"
test-native-linux-bitmap-shift:
	$(PYTHON) -I -S -B tests/test_linux_bitmap_shift_v1_native.py --core-compiler "$(HIA_SHIFT_TOOLS)/qualified-tools/core/native-compiler-rebuilt-2" --compiler-directory "$(HIA_SHIFT_TOOLS)/qualified-tools/disjoint" --output "$(HIA_SHIFT_OUTPUT)"
replay-native-linux-bitmap-shift:
	$(PYTHON) -I -S -B tests/test_linux_bitmap_shift_v1_native.py --verify-saved "$(HIA_SHIFT_OUTPUT)"
	$(PYTHON) -I -S -B tests/test_linux_bitmap_shift_v1_replay.py --saved "$(HIA_SHIFT_OUTPUT)"
