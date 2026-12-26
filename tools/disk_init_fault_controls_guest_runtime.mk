# SPDX-License-Identifier: GPL-2.0-only
# Explicit runtime102 guest evidence; no default runtime/profile selection.
PYTHON ?= python3
FAULT_GUEST_ROOT ?= build/disk-init-fault-controls
FAULT_RUNTIME_REPORT ?= $(FAULT_GUEST_ROOT)/runtime/report.json
FAULT_GUEST_OUTPUT ?= $(FAULT_GUEST_ROOT)/guest
FAULT_GUEST_REPORT ?= $(FAULT_GUEST_OUTPUT)/report.json
FAULT_QEMU ?= build/qualified-qemu/runtime/run-qemu
FAULT_QEMU_BINARY ?= build/qualified-qemu/runtime/usr/bin/qemu-system-x86_64

.PHONY: check-disk-init-fault-controls-guest-evidence test-disk-init-fault-controls-guest verify-disk-init-fault-controls-guest

check-disk-init-fault-controls-guest-evidence:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_guest_evidence.py

test-disk-init-fault-controls-guest:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_runtime.py \
		--runtime-report "$(FAULT_RUNTIME_REPORT)" --qemu "$(FAULT_QEMU)" \
		--qemu-binary "$(FAULT_QEMU_BINARY)" --output "$(FAULT_GUEST_OUTPUT)"

verify-disk-init-fault-controls-guest:
	$(PYTHON) -I -S -B -c 'import json,sys; r=json.load(open(sys.argv[1])); assert r["status"]=="PASS" and r["complete_eight_case_campaign"] is True; assert (r["boots"],r["delivered_exceptions"],r["actual_syscalls"],r["completed_returns"],r["traced_native_calls"])==(8,6,154,154,18)' "$(FAULT_GUEST_REPORT)"
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_runtime.py --verify-report "$(FAULT_GUEST_REPORT)"
