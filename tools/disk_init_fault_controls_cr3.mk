# SPDX-License-Identifier: GPL-2.0-only
# Additive test-only CR3 callers; leaves the default runtime profile unchanged.
PYTHON ?= python3
FAULT_CR3_RUNTIME_REPORT ?=
FAULT_CR3_QEMU ?=
FAULT_CR3_QEMU_BINARY ?=
FAULT_CR3_OUTPUT ?= build/disk-init-fault-controls-cr34

.PHONY: test-disk-init-fault-controls-cr3-unit test-disk-init-fault-controls-cr3 verify-disk-init-fault-controls-cr3

test-disk-init-fault-controls-cr3-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_cr3.py

test-disk-init-fault-controls-cr3:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_cr3.py \
	  --runtime-report "$(FAULT_CR3_RUNTIME_REPORT)" \
	  --qemu "$(FAULT_CR3_QEMU)" --qemu-binary "$(FAULT_CR3_QEMU_BINARY)" \
	  --output "$(FAULT_CR3_OUTPUT)"

verify-disk-init-fault-controls-cr3:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_cr3.py \
	  --verify-report "$(FAULT_CR3_OUTPUT)/report.json"
