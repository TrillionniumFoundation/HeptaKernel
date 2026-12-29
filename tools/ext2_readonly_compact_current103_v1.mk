# SPDX-License-Identifier: GPL-2.0-only
PYTHON ?= python3
EXT2_COMPACT_CURRENT103_BASELINE ?=
EXT2_COMPACT_CURRENT103_ORDINARY ?=
EXT2_COMPACT_CURRENT103_COMPILER ?=
EXT2_COMPACT_CURRENT103_OUTPUT ?= build/ext2-readonly-compact-current103-v1
EXT2_COMPACT_CURRENT103_SAVED_REPORT ?=
EXT2_COMPACT_CURRENT103_REPLAY_OUTPUT ?= build/ext2-readonly-compact-current103-verify-v1

.PHONY: build-ext2-readonly-compact-current103-v1 verify-ext2-readonly-compact-current103-v1
build-ext2-readonly-compact-current103-v1:
	$(PYTHON) -I -S -B tests/ext2_readonly_compact_current103_v1_support.py --baseline-report "$(EXT2_COMPACT_CURRENT103_BASELINE)" --ordinary-report "$(EXT2_COMPACT_CURRENT103_ORDINARY)" --compiler-dir "$(EXT2_COMPACT_CURRENT103_COMPILER)" --output "$(EXT2_COMPACT_CURRENT103_OUTPUT)"

verify-ext2-readonly-compact-current103-v1:
	$(PYTHON) -I -S -B tests/ext2_readonly_compact_current103_v1_support.py --verify-only "$(EXT2_COMPACT_CURRENT103_SAVED_REPORT)" --output "$(EXT2_COMPACT_CURRENT103_REPLAY_OUTPUT)"
