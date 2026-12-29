# SPDX-License-Identifier: GPL-2.0-only
PYTHON ?= python3
EXT2_COMPACT_COMPILER ?=
EXT2_COMPACT_OUTPUT ?= build/ext2-readonly-compact-v1
EXT2_COMPACT_SOURCE_REPORT ?= build/ext2-readonly-compact-source-v1/report.json
EXT2_COMPACT_SAVED_REPORT ?=
EXT2_COMPACT_REPLAY_OUTPUT ?= build/ext2-readonly-compact-replay-v1

.PHONY: source-ext2-readonly-compact-v1 test-ext2-readonly-compact-v1 verify-ext2-readonly-compact-v1
source-ext2-readonly-compact-v1:
	$(PYTHON) -I -S -B tools/author_ext2_readonly_compact_v1.py --check --report "$(EXT2_COMPACT_SOURCE_REPORT)"

test-ext2-readonly-compact-v1:
	$(PYTHON) -I -S -B tests/test_ext2_readonly_compact_v1.py --compiler-dir "$(EXT2_COMPACT_COMPILER)" --output "$(EXT2_COMPACT_OUTPUT)"

verify-ext2-readonly-compact-v1:
	$(PYTHON) -I -S -B tests/test_ext2_readonly_compact_v1.py --replay "$(EXT2_COMPACT_SAVED_REPORT)" --output "$(EXT2_COMPACT_REPLAY_OUTPUT)"
