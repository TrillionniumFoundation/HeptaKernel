# SPDX-License-Identifier: GPL-2.0-only
# Run from the repository root; each output directory must be fresh.
PYTHON ?= python3
HIA_HANDOFF_TOOLS ?= $(abspath ../heptakernel-bitmap-anon-handoff-tools)
HIA_HANDOFF_SOURCE_OUTPUT ?= $(abspath ../heptakernel-bitmap-anon-handoff-source)
HIA_HANDOFF_NATIVE_OUTPUT ?= $(abspath ../heptakernel-bitmap-anon-handoff-native)
HIA_HANDOFF_REPLAY_OUTPUT ?= $(abspath ../heptakernel-bitmap-anon-handoff-replay.json)
.DEFAULT_GOAL := test-bitmap-anon-handoff
.PHONY: check-bitmap-anon-handoff-source restore-bitmap-anon-handoff-tools test-native-bitmap-anon-handoff replay-native-bitmap-anon-handoff test-bitmap-anon-handoff

check-bitmap-anon-handoff-source:
	$(PYTHON) -I -S -B tests/test_disk_init_bitmap_anon_handoff_v1.py --source-only --output "$(HIA_HANDOFF_SOURCE_OUTPUT)"

restore-bitmap-anon-handoff-tools:
	$(PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(HIA_HANDOFF_TOOLS)"

test-native-bitmap-anon-handoff:
	$(PYTHON) -I -S -B tests/test_disk_init_bitmap_anon_handoff_v1.py --core-compiler "$(HIA_HANDOFF_TOOLS)/qualified-tools/core/native-compiler-rebuilt-2" --disjoint-compiler-directory "$(HIA_HANDOFF_TOOLS)/qualified-tools/disjoint" --output "$(HIA_HANDOFF_NATIVE_OUTPUT)"

replay-native-bitmap-anon-handoff:
	$(PYTHON) -I -S -B tests/test_disk_init_bitmap_anon_handoff_v1.py --replay "$(HIA_HANDOFF_NATIVE_OUTPUT)/report.json" --output "$(HIA_HANDOFF_REPLAY_OUTPUT)"

# These recursive commands preserve ordering even under make -j.
test-bitmap-anon-handoff:
	$(MAKE) --no-print-directory -f tools/disk_init_bitmap_anon_handoff_v1.mk check-bitmap-anon-handoff-source
	$(MAKE) --no-print-directory -f tools/disk_init_bitmap_anon_handoff_v1.mk restore-bitmap-anon-handoff-tools
	$(MAKE) --no-print-directory -f tools/disk_init_bitmap_anon_handoff_v1.mk test-native-bitmap-anon-handoff
	$(MAKE) --no-print-directory -f tools/disk_init_bitmap_anon_handoff_v1.mk replay-native-bitmap-anon-handoff
