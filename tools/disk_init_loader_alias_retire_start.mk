# SPDX-License-Identifier: GPL-2.0-only
# Standalone qualification only. This file is not included by the root Makefile.
LAR_PYTHON ?= python3
LAR_BUILD ?= build/loader-alias-retire-start
LAR_KERNEL_COMPILER_DIR ?= build/hia-native-kernel-compiler
LAR_NATIVE_DIR ?= $(LAR_BUILD)/native
LAR_HOST_DIR ?= $(LAR_BUILD)/host
LAR_GUEST_DIR ?= $(LAR_BUILD)/guest
LAR_QEMU ?=
LAR_QEMU_BINARY ?=

.DEFAULT_GOAL := loader-alias-start
.NOTPARALLEL:
.PHONY: loader-alias-start loader-alias-start-source loader-alias-start-native \
        loader-alias-start-host loader-alias-start-guest loader-alias-start-replay

loader-alias-start: loader-alias-start-native loader-alias-start-host loader-alias-start-guest loader-alias-start-replay

loader-alias-start-source:
	$(LAR_PYTHON) -I -S -B tools/author_disk_init_loader_alias_retire_start.py --check

loader-alias-start-native: loader-alias-start-source
	$(LAR_PYTHON) -I -S -B tests/disk_init_loader_alias_retire_start_build_support.py --kernel-compiler-dir "$(LAR_KERNEL_COMPILER_DIR)" --output "$(LAR_NATIVE_DIR)"

loader-alias-start-host:
	$(LAR_PYTHON) -I -S -B tests/test_disk_init_loader_alias_retire_start.py --component-report "$(LAR_NATIVE_DIR)/report.json" --output "$(LAR_HOST_DIR)"

loader-alias-start-guest:
	test -n "$(LAR_QEMU)" && test -n "$(LAR_QEMU_BINARY)"
	$(LAR_PYTHON) -I -S -B tests/test_disk_init_loader_alias_retire_start_guest.py --component-report "$(LAR_NATIVE_DIR)/report.json" --qemu "$(LAR_QEMU)" --qemu-binary "$(LAR_QEMU_BINARY)" --output "$(LAR_GUEST_DIR)"

loader-alias-start-replay:
	$(LAR_PYTHON) -I -S -B tools/author_disk_init_loader_alias_retire_start.py --check
	$(LAR_PYTHON) -I -S -B tests/disk_init_loader_alias_retire_start_build_support.py --verify-only "$(LAR_NATIVE_DIR)/report.json"
	$(LAR_PYTHON) -I -S -B tests/test_disk_init_loader_alias_retire_start.py --verify-only "$(LAR_HOST_DIR)/report.json"
	$(LAR_PYTHON) -I -S -B tests/test_disk_init_loader_alias_retire_start_guest.py --verify-only "$(LAR_GUEST_DIR)/report.json"
