# SPDX-License-Identifier: GPL-2.0-only
# Additive candidate consumers; does not select the default runtime profile.
PYTHON ?= python3
FAULT_MEMORY_RUNTIME_REPORT ?=
FAULT_MEMORY_QEMU ?=
FAULT_MEMORY_QEMU_BINARY ?=
FAULT_MEMORY_OUTPUT ?= build/disk-init-fault-controls-memory16

.PHONY: test-disk-init-fault-controls-memory-unit test-disk-init-fault-controls-memory verify-disk-init-fault-controls-memory

test-disk-init-fault-controls-memory-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_memory.py

test-disk-init-fault-controls-memory:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_memory.py \
	  --runtime-report "$(FAULT_MEMORY_RUNTIME_REPORT)" \
	  --qemu "$(FAULT_MEMORY_QEMU)" --qemu-binary "$(FAULT_MEMORY_QEMU_BINARY)" \
	  --output "$(FAULT_MEMORY_OUTPUT)"

verify-disk-init-fault-controls-memory:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_memory.py \
	  --verify-report "$(FAULT_MEMORY_OUTPUT)/report.json"
