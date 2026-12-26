# SPDX-License-Identifier: GPL-2.0-only
# Explicit runtime102 consumer matrix; default runtime selection is unchanged.
PYTHON ?= python3
FAULT_MATRIX_RUNTIME_REPORT ?= build/disk-init-fault-controls/runtime/report.json
FAULT_MATRIX_OUTPUT ?= build/disk-init-fault-controls/baseline34
FAULT_MATRIX_REPORT ?= $(FAULT_MATRIX_OUTPUT)/report.json
FAULT_MATRIX_QEMU ?= build/qualified-qemu/runtime/run-qemu
FAULT_MATRIX_QEMU_BINARY ?= build/qualified-qemu/runtime/usr/bin/qemu-system-x86_64

.PHONY: test-disk-init-fault-controls-matrix-unit test-disk-init-fault-controls-matrix verify-disk-init-fault-controls-matrix

test-disk-init-fault-controls-matrix-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_matrix.py

test-disk-init-fault-controls-matrix:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_matrix.py \
		--runtime-report "$(FAULT_MATRIX_RUNTIME_REPORT)" \
		--qemu "$(FAULT_MATRIX_QEMU)" --qemu-binary "$(FAULT_MATRIX_QEMU_BINARY)" \
		--output "$(FAULT_MATRIX_OUTPUT)"

verify-disk-init-fault-controls-matrix:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_matrix.py \
		--verify-report "$(FAULT_MATRIX_REPORT)"
