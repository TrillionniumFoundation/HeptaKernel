# SPDX-License-Identifier: GPL-2.0-only
# Run from the repository root with fresh output directories.
PYTHON ?= python3
HIA_BOOT_BITMAP_TOOLS ?= $(abspath ../heptakernel-boot-bitmap-owner-tools)
HIA_BOOT_BITMAP_OUTPUT ?= $(abspath ../heptakernel-boot-bitmap-owner-host)
HIA_BOOT_BITMAP_SOURCE_OUTPUT ?= $(abspath ../heptakernel-boot-bitmap-owner-source)
HIA_BOOT_BITMAP_COMPACT_OUTPUT ?= $(abspath ../heptakernel-memory-start-compact-host)
HIA_BOOT_BITMAP_COMPACT_SOURCE_OUTPUT ?= $(abspath ../heptakernel-memory-start-compact-source)
.DEFAULT_GOAL := test-boot-bitmap-memory-owner
.PHONY: check-boot-bitmap-memory-owner-source restore-boot-bitmap-memory-owner-tools test-native-boot-bitmap-memory-owner test-boot-bitmap-memory-owner

check-boot-bitmap-memory-owner-source:
	$(PYTHON) -I -S -B tests/test_disk_boot_bitmap_memory_start_v1.py --source-only --output "$(HIA_BOOT_BITMAP_SOURCE_OUTPUT)"

restore-boot-bitmap-memory-owner-tools:
	$(PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(HIA_BOOT_BITMAP_TOOLS)"

test-native-boot-bitmap-memory-owner:
	$(PYTHON) -I -S -B tests/test_disk_boot_bitmap_memory_start_v1.py --core-compiler "$(HIA_BOOT_BITMAP_TOOLS)/qualified-tools/core/native-compiler-rebuilt-2" --disjoint-compiler-directory "$(HIA_BOOT_BITMAP_TOOLS)/qualified-tools/disjoint" --output "$(HIA_BOOT_BITMAP_OUTPUT)"

# Explicit ordering also applies when the caller uses make -j.
test-boot-bitmap-memory-owner:
	$(MAKE) --no-print-directory -f tools/disk_boot_bitmap_memory_start_v1.mk check-boot-bitmap-memory-owner-source
	$(MAKE) --no-print-directory -f tools/disk_boot_bitmap_memory_start_v1.mk restore-boot-bitmap-memory-owner-tools
	$(MAKE) --no-print-directory -f tools/disk_boot_bitmap_memory_start_v1.mk test-native-boot-bitmap-memory-owner

.PHONY: check-compact-memory-start-source test-native-compact-memory-start replay-native-compact-memory-start

check-compact-memory-start-source:
	$(PYTHON) -I -S -B tests/test_disk_init_memory_start_compact_v1.py --source-only --output "$(HIA_BOOT_BITMAP_COMPACT_SOURCE_OUTPUT)"

test-native-compact-memory-start:
	$(PYTHON) -I -S -B tests/test_disk_init_memory_start_compact_v1.py --core-compiler "$(HIA_BOOT_BITMAP_TOOLS)/qualified-tools/core/native-compiler-rebuilt-2" --views-compiler-directory "$(HIA_BOOT_BITMAP_TOOLS)/qualified-tools/views" --disjoint-compiler-directory "$(HIA_BOOT_BITMAP_TOOLS)/qualified-tools/disjoint" --output "$(HIA_BOOT_BITMAP_COMPACT_OUTPUT)"

replay-native-compact-memory-start:
	$(PYTHON) -I -S -B tests/test_disk_init_memory_start_compact_v1.py --replay --output "$(HIA_BOOT_BITMAP_COMPACT_OUTPUT)"
