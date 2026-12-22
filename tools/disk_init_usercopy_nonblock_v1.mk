# SPDX-License-Identifier: GPL-2.0-only
# Separate full-bridge/NONBLOCK image; no default profile selection.
PYTHON ?= python3
UCNB_V1_ROOT ?= build/disk-init-usercopy-nonblock-v1
UCNB_V1_USER_VIEWS_COMPILER_DIR ?= .toolchain/user-views-compiler
UCNB_V1_NONBLOCK_REPORT ?= build/disk-init-nonblock/native/report.json
UCNB_V1_BASELINE_REPORT ?= build/disk-init-runtime/report.json
UCNB_V1_BASELINE_READBACK ?= build/disk-init-workspace-claim/baseline-readback.json
UCNB_V1_NATIVE_REPORT ?= $(UCNB_V1_ROOT)/native/report.json
UCNB_V1_RUNTIME_REPORT ?= $(UCNB_V1_ROOT)/runtime/report.json
UCNB_V1_GUEST_REPORT ?= $(UCNB_V1_ROOT)/guest/report.json
UCNB_V1_QEMU ?= build/qualified-qemu/runtime/run-qemu

.PHONY: check-disk-init-usercopy-nonblock-v1-source build-disk-init-usercopy-nonblock-v1-native build-disk-init-usercopy-nonblock-v1-runtime test-disk-init-usercopy-nonblock-v1-guest verify-disk-init-usercopy-nonblock-v1-saved disk-init-usercopy-nonblock-v1-all

check-disk-init-usercopy-nonblock-v1-source:
	$(PYTHON) -I -S -B tools/author_disk_init_usercopy_nonblock_v1.py --check
	$(PYTHON) -I -S -B tools/author_disk_init_usercopy_nonblock_v1_runtime.py --check

build-disk-init-usercopy-nonblock-v1-native:
	$(PYTHON) -I -S -B tests/disk_init_usercopy_nonblock_v1_build_support.py \
		--user-views-compiler-dir "$(UCNB_V1_USER_VIEWS_COMPILER_DIR)" \
		--nonblock-report "$(UCNB_V1_NONBLOCK_REPORT)" --output "$(UCNB_V1_ROOT)/native"

build-disk-init-usercopy-nonblock-v1-runtime:
	$(PYTHON) -I -S -B tools/build_disk_init_usercopy_nonblock_v1_runtime.py \
		--baseline-report "$(UCNB_V1_BASELINE_REPORT)" --baseline-readback "$(UCNB_V1_BASELINE_READBACK)" \
		--component-report "$(UCNB_V1_NATIVE_REPORT)" --output "$(UCNB_V1_ROOT)/runtime"

test-disk-init-usercopy-nonblock-v1-guest:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_usercopy_nonblock_v1.py \
		--runtime-report "$(UCNB_V1_RUNTIME_REPORT)" --qemu "$(UCNB_V1_QEMU)" --output "$(UCNB_V1_ROOT)/guest"

# A filtered development report cannot satisfy the complete release gate.
verify-disk-init-usercopy-nonblock-v1-saved:
	$(PYTHON) -I -S -B -c 'import json,sys; r=json.load(open(sys.argv[1])); assert r["status"]=="PASS" and r["full_matrix_qualified"] is True; assert (r["boots"],r["baseline_boots"],r["total_boots"],r["positive_syscalls"],r["completed_returns"])==(8,6,14,232,228)' "$(UCNB_V1_GUEST_REPORT)"
	$(PYTHON) -I -S -B tests/test_guest_disk_init_usercopy_nonblock_v1.py --verify-report "$(UCNB_V1_GUEST_REPORT)"

# Keep dependent stages ordered even when the caller selects make -j.
disk-init-usercopy-nonblock-v1-all:
	+$(MAKE) -f tools/disk_init_usercopy_nonblock_v1.mk check-disk-init-usercopy-nonblock-v1-source
	+$(MAKE) -f tools/disk_init_usercopy_nonblock_v1.mk build-disk-init-usercopy-nonblock-v1-native
	+$(MAKE) -f tools/disk_init_usercopy_nonblock_v1.mk build-disk-init-usercopy-nonblock-v1-runtime
	+$(MAKE) -f tools/disk_init_usercopy_nonblock_v1.mk test-disk-init-usercopy-nonblock-v1-guest
	+$(MAKE) -f tools/disk_init_usercopy_nonblock_v1.mk verify-disk-init-usercopy-nonblock-v1-saved
