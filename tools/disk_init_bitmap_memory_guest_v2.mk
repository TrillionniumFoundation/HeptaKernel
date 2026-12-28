# SPDX-License-Identifier: GPL-2.0-only
# Run from the repository root with fresh output directories.
PYTHON ?= python3
HIA_BITMAP_MEMORY_TOOLS ?= $(abspath ../heptakernel-bitmap-memory-tools)
HIA_BITMAP_MEMORY_BUILD ?= $(abspath ../heptakernel-bitmap-memory-build)
HIA_BITMAP_MEMORY_EXECUTION ?= $(abspath ../heptakernel-bitmap-memory-execution)
HIA_BITMAP_MEMORY_REPLAY ?= $(abspath ../heptakernel-bitmap-memory-replay.json)
HIA_BITMAP_MEMORY_TEMP ?= $(abspath ../heptakernel-bitmap-memory-tmp)
.DEFAULT_GOAL := test-bitmap-memory-guests
.PHONY: restore-bitmap-memory-tools build-bitmap-memory-guests run-bitmap-memory-guests replay-bitmap-memory-guests test-bitmap-memory-guests
restore-bitmap-memory-tools:
	mkdir -p "$(HIA_BITMAP_MEMORY_TEMP)"
	TMPDIR="$(HIA_BITMAP_MEMORY_TEMP)" $(PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(HIA_BITMAP_MEMORY_TOOLS)"
build-bitmap-memory-guests:
	mkdir -p "$(HIA_BITMAP_MEMORY_TEMP)"
	TMPDIR="$(HIA_BITMAP_MEMORY_TEMP)" $(PYTHON) -I -S -B tests/test_disk_init_bitmap_memory_guest_v2.py --build "$(HIA_BITMAP_MEMORY_BUILD)" --tools "$(HIA_BITMAP_MEMORY_TOOLS)/qualified-tools"
run-bitmap-memory-guests:
	TMPDIR="$(HIA_BITMAP_MEMORY_TEMP)" $(PYTHON) -I -S -B tests/test_disk_init_bitmap_memory_guest_v2.py --execute "$(HIA_BITMAP_MEMORY_BUILD)/report.json" --output "$(HIA_BITMAP_MEMORY_EXECUTION)"
replay-bitmap-memory-guests:
	TMPDIR="$(HIA_BITMAP_MEMORY_TEMP)" $(PYTHON) -I -S -B tests/test_disk_init_bitmap_memory_guest_v2.py --replay "$(HIA_BITMAP_MEMORY_EXECUTION)/report.json" --output "$(HIA_BITMAP_MEMORY_REPLAY)" --controls
test-bitmap-memory-guests:
	$(MAKE) --no-print-directory -f tools/disk_init_bitmap_memory_guest_v2.mk restore-bitmap-memory-tools
	$(MAKE) --no-print-directory -f tools/disk_init_bitmap_memory_guest_v2.mk build-bitmap-memory-guests
	$(MAKE) --no-print-directory -f tools/disk_init_bitmap_memory_guest_v2.mk run-bitmap-memory-guests
	$(MAKE) --no-print-directory -f tools/disk_init_bitmap_memory_guest_v2.mk replay-bitmap-memory-guests
