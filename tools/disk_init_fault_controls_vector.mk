# SPDX-License-Identifier: GPL-2.0-only
# Additive candidate vector/ioctl consumers; original Linux reference is required.
PYTHON ?= python3
FAULT_VECTOR_RUNTIME_REPORT ?=
FAULT_VECTOR_LINUX_REFERENCE_REPORT ?=
FAULT_VECTOR_QEMU ?=
FAULT_VECTOR_QEMU_BINARY ?=
FAULT_VECTOR_OUTPUT ?= build/disk-init-fault-controls-vector40

.PHONY: test-disk-init-fault-controls-vector-unit test-disk-init-fault-controls-vector verify-disk-init-fault-controls-vector

test-disk-init-fault-controls-vector-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_vector.py

test-disk-init-fault-controls-vector:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_vector.py \
	  --runtime-report "$(FAULT_VECTOR_RUNTIME_REPORT)" \
	  --linux-reference-report "$(FAULT_VECTOR_LINUX_REFERENCE_REPORT)" \
	  --qemu "$(FAULT_VECTOR_QEMU)" --qemu-binary "$(FAULT_VECTOR_QEMU_BINARY)" \
	  --output "$(FAULT_VECTOR_OUTPUT)"

verify-disk-init-fault-controls-vector:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_vector.py \
	  --verify-report "$(FAULT_VECTOR_OUTPUT)/report.json"
