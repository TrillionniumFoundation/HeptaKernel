# SPDX-License-Identifier: GPL-2.0-only
# Explicit candidate only: the default 101-object runtime selection is unchanged.
PYTHON ?= python3
DPS_V1_ROOT ?= build/disk-init-device-prepare-string-v1
DPS_V1_BASELINE_REPORT ?= build/disk-init-runtime/report.json
DPS_V1_COMPONENT_REPORT ?= $(DPS_V1_ROOT)/native/report.json
DPS_V1_RUNTIME_REPORT ?= $(DPS_V1_ROOT)/runtime/report.json
DPS_V1_GUEST_REPORT ?= $(DPS_V1_ROOT)/guest/report.json
DPS_V1_QEMU ?= build/qualified-qemu/runtime/run-qemu
DPS_V1_QEMU_BINARY ?= build/qualified-qemu/runtime/usr/bin/qemu-system-x86_64

.PHONY: check-disk-init-device-string-source build-disk-init-device-string-runtime \
 test-disk-init-device-string-guest verify-disk-init-device-string-saved disk-init-device-string-all

check-disk-init-device-string-source:
	$(PYTHON) -I -S -B tools/author_disk_init_device_prepare_string_v1_runtime.py --check
	$(PYTHON) -I -S -B tests/test_disk_init_device_prepare_string_v1_runtime_binding.py
	$(PYTHON) -I -S -B tests/test_runtime103_qmp_binding.py

build-disk-init-device-string-runtime:
	$(PYTHON) -I -S -B tools/build_disk_init_device_prepare_string_v1_runtime.py \
		--baseline-report "$(DPS_V1_BASELINE_REPORT)" --component-report "$(DPS_V1_COMPONENT_REPORT)" \
		--output "$(DPS_V1_ROOT)/runtime"
	$(PYTHON) -I -S -B tests/test_disk_init_device_prepare_string_v1_runtime_binding.py \
		--runtime-report "$(DPS_V1_RUNTIME_REPORT)"

test-disk-init-device-string-guest:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_device_prepare_string_v1.py \
		--runtime-report "$(DPS_V1_RUNTIME_REPORT)" --qemu "$(DPS_V1_QEMU)" \
		--qemu-binary "$(DPS_V1_QEMU_BINARY)" --output "$(DPS_V1_ROOT)/guest"

verify-disk-init-device-string-saved:
	$(PYTHON) -I -S -B -c 'import json,sys; r=json.load(open(sys.argv[1])); assert r["status"]=="PASS" and r["full_matrix_qualified"] is True; assert (r["boots"],r["actual_syscalls"],r["completed_returns"])==(34,1074,1068)' "$(DPS_V1_GUEST_REPORT)"
	$(PYTHON) -I -S -B tests/test_guest_disk_init_device_prepare_string_v1.py --verify-report "$(DPS_V1_GUEST_REPORT)"

# Sequential dependent stages remain ordered with make -j.
disk-init-device-string-all:
	+$(MAKE) -f tools/disk_init_device_prepare_string_v1_runtime.mk check-disk-init-device-string-source
	+$(MAKE) -f tools/disk_init_device_prepare_string_v1_runtime.mk build-disk-init-device-string-runtime
	+$(MAKE) -f tools/disk_init_device_prepare_string_v1_runtime.mk test-disk-init-device-string-guest
	+$(MAKE) -f tools/disk_init_device_prepare_string_v1_runtime.mk verify-disk-init-device-string-saved
