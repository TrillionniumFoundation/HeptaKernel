# SPDX-License-Identifier: GPL-2.0-only
# Additive candidate consumer; keeps the default runtime profile unchanged.
PYTHON ?= python3
FAULT_PMM_RUNTIME_REPORT ?=
FAULT_PMM_QEMU ?=
FAULT_PMM_QEMU_BINARY ?=
FAULT_PMM_OUTPUT ?= build/disk-init-fault-controls-pmm10

.PHONY: test-disk-init-fault-controls-pmm-unit test-disk-init-fault-controls-pmm verify-disk-init-fault-controls-pmm

test-disk-init-fault-controls-pmm-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_pmm.py

test-disk-init-fault-controls-pmm:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_pmm.py \
	  --runtime-report "$(FAULT_PMM_RUNTIME_REPORT)" \
	  --qemu "$(FAULT_PMM_QEMU)" --qemu-binary "$(FAULT_PMM_QEMU_BINARY)" \
	  --output "$(FAULT_PMM_OUTPUT)"

verify-disk-init-fault-controls-pmm:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_pmm.py \
	  --verify-report "$(FAULT_PMM_OUTPUT)/report.json"
