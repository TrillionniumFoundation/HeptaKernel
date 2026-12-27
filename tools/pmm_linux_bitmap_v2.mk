# SPDX-License-Identifier: GPL-2.0-only
# Run from the repository root with make -f tools/pmm_linux_bitmap_v2.mk.
# Build, tool, and execution outputs must be fresh directories outside the source tree.
PYTHON ?= python3
QEMU ?= qemu-system-x86_64
HIA_PMM_TOOLS ?= $(abspath ../heptakernel-pmm-linux-bitmap-v2-tools)
HIA_PMM_BUILD ?= $(abspath ../heptakernel-pmm-linux-bitmap-v2-build)
HIA_PMM_EXECUTION ?= $(abspath ../heptakernel-pmm-linux-bitmap-v2-execution)
HIA_PMM_REPLAY ?= $(abspath ../heptakernel-pmm-linux-bitmap-v2-replay.json)
.DEFAULT_GOAL := test-pmm-linux-bitmap-v2
.PHONY: restore-pmm-linux-bitmap-v2-tools build-pmm-linux-bitmap-v2-guests run-pmm-linux-bitmap-v2-guests replay-pmm-linux-bitmap-v2-guests test-pmm-linux-bitmap-v2

restore-pmm-linux-bitmap-v2-tools:
	$(PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(HIA_PMM_TOOLS)"

build-pmm-linux-bitmap-v2-guests:
	$(PYTHON) -I -S -B tests/test_pmm_linux_bitmap_v2_qemu.py --core-compiler "$(HIA_PMM_TOOLS)/qualified-tools/core/native-compiler-rebuilt-2" --compiler-directory "$(HIA_PMM_TOOLS)/qualified-tools/disjoint" --output "$(HIA_PMM_BUILD)"

run-pmm-linux-bitmap-v2-guests:
	$(PYTHON) -I -S -B "$(HIA_PMM_BUILD)/payload/tools/run_pmm_linux_bitmap_v2_guest.py" --bundle "$(HIA_PMM_BUILD)/payload" --output "$(HIA_PMM_EXECUTION)" --qemu "$(QEMU)"

replay-pmm-linux-bitmap-v2-guests:
	$(PYTHON) -I -S -B tests/test_pmm_linux_bitmap_v2_qemu.py --verify-saved "$(HIA_PMM_BUILD)" "$(HIA_PMM_EXECUTION)"
	$(PYTHON) -I -S -B tests/test_pmm_linux_bitmap_v2_replay.py --build "$(HIA_PMM_BUILD)" --execution "$(HIA_PMM_EXECUTION)" --output "$(HIA_PMM_REPLAY)"

# Recursive recipes preserve the required order even when the caller passes -j.
# Individual targets also allow saved replay without new compiles or guest boots.
test-pmm-linux-bitmap-v2:
	$(MAKE) --no-print-directory -f tools/pmm_linux_bitmap_v2.mk restore-pmm-linux-bitmap-v2-tools
	$(MAKE) --no-print-directory -f tools/pmm_linux_bitmap_v2.mk build-pmm-linux-bitmap-v2-guests
	$(MAKE) --no-print-directory -f tools/pmm_linux_bitmap_v2.mk run-pmm-linux-bitmap-v2-guests
	$(MAKE) --no-print-directory -f tools/pmm_linux_bitmap_v2.mk replay-pmm-linux-bitmap-v2-guests
