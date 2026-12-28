# SPDX-License-Identifier: GPL-2.0-only
# Run from the repository root; each campaign uses fresh output paths.
PYTHON ?= python3
HIA_BITMAP_MEMORY_TOOLS ?= $(abspath ../heptakernel-bitmap-memory-tools)
HIA_BITMAP_MEMORY_BUILD ?= $(abspath ../heptakernel-bitmap-memory-build)
HIA_BITMAP_MEMORY_EXECUTION ?= $(abspath ../heptakernel-bitmap-memory-execution)
HIA_BITMAP_MEMORY_REPLAY ?= $(abspath ../heptakernel-bitmap-memory-replay.json)
HIA_BITMAP_MEMORY_TEMP ?= $(abspath ../heptakernel-bitmap-memory-tmp)
HIA_BITMAP_MEMORY_EXECUTION_GUARD ?= $(HIA_BITMAP_MEMORY_EXECUTION).guard.json
HIA_BITMAP_MEMORY_REPLAY_GUARD ?= $(HIA_BITMAP_MEMORY_REPLAY).guard.json
BITMAP_MEMORY_GUARD := tools/guard_disk_init_bitmap_memory_guest_tools.py
.DEFAULT_GOAL := test-bitmap-memory-guests
.PHONY: restore-bitmap-memory-tools build-bitmap-memory-guests run-bitmap-memory-guests replay-bitmap-memory-guests test-bitmap-memory-guests
restore-bitmap-memory-tools: $(HIA_BITMAP_MEMORY_TOOLS)/report.json
build-bitmap-memory-guests: $(HIA_BITMAP_MEMORY_BUILD)/report.json
run-bitmap-memory-guests: $(HIA_BITMAP_MEMORY_EXECUTION_GUARD)
	TMPDIR="$(HIA_BITMAP_MEMORY_TEMP)" $(PYTHON) -I -S -B $(BITMAP_MEMORY_GUARD) --verify "$(HIA_BITMAP_MEMORY_EXECUTION_GUARD)"
replay-bitmap-memory-guests: $(HIA_BITMAP_MEMORY_REPLAY_GUARD)
	TMPDIR="$(HIA_BITMAP_MEMORY_TEMP)" $(PYTHON) -I -S -B $(BITMAP_MEMORY_GUARD) --verify "$(HIA_BITMAP_MEMORY_REPLAY_GUARD)"
test-bitmap-memory-guests: replay-bitmap-memory-guests

# File dependencies serialize all four stages even when several goals use -j.
# Existing receipts are checked by the phony public run/replay targets.
$(HIA_BITMAP_MEMORY_TOOLS)/report.json:
	mkdir -p "$(HIA_BITMAP_MEMORY_TEMP)"
	TMPDIR="$(HIA_BITMAP_MEMORY_TEMP)" $(PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(HIA_BITMAP_MEMORY_TOOLS)"
$(HIA_BITMAP_MEMORY_BUILD)/report.json: | $(HIA_BITMAP_MEMORY_TOOLS)/report.json
	mkdir -p "$(HIA_BITMAP_MEMORY_TEMP)"
	TMPDIR="$(HIA_BITMAP_MEMORY_TEMP)" $(PYTHON) -I -S -B tests/test_disk_init_bitmap_memory_guest_v2.py --build "$(HIA_BITMAP_MEMORY_BUILD)" --tools "$(HIA_BITMAP_MEMORY_TOOLS)/qualified-tools"
$(HIA_BITMAP_MEMORY_EXECUTION_GUARD): | $(HIA_BITMAP_MEMORY_BUILD)/report.json
	TMPDIR="$(HIA_BITMAP_MEMORY_TEMP)" $(PYTHON) -I -S -B $(BITMAP_MEMORY_GUARD) --execute "$(HIA_BITMAP_MEMORY_BUILD)/report.json" --output "$(HIA_BITMAP_MEMORY_EXECUTION)" --receipt "$(HIA_BITMAP_MEMORY_EXECUTION_GUARD)"
$(HIA_BITMAP_MEMORY_REPLAY_GUARD): | $(HIA_BITMAP_MEMORY_EXECUTION_GUARD)
	TMPDIR="$(HIA_BITMAP_MEMORY_TEMP)" $(PYTHON) -I -S -B $(BITMAP_MEMORY_GUARD) --verify "$(HIA_BITMAP_MEMORY_EXECUTION_GUARD)"
	TMPDIR="$(HIA_BITMAP_MEMORY_TEMP)" $(PYTHON) -I -S -B $(BITMAP_MEMORY_GUARD) --replay "$(HIA_BITMAP_MEMORY_EXECUTION)/report.json" --output "$(HIA_BITMAP_MEMORY_REPLAY)" --receipt "$(HIA_BITMAP_MEMORY_REPLAY_GUARD)"
