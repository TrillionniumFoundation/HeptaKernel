# SPDX-License-Identifier: GPL-2.0-only
# Additive unchanged-image consumer; leaves the default runtime profile unchanged.
PYTHON ?= python3
FAULT_EXEC_FETCH_RUNTIME_REPORT ?=
FAULT_EXEC_FETCH_QEMU ?=
FAULT_EXEC_FETCH_QEMU_BINARY ?=
FAULT_EXEC_FETCH_OUTPUT ?= build/disk-init-fault-controls-exec-fetch10

.PHONY: test-disk-init-fault-controls-exec-fetch-unit test-disk-init-fault-controls-exec-fetch verify-disk-init-fault-controls-exec-fetch

test-disk-init-fault-controls-exec-fetch-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_exec_fetch.py

test-disk-init-fault-controls-exec-fetch:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_exec_fetch.py \
	  --runtime-report "$(FAULT_EXEC_FETCH_RUNTIME_REPORT)" \
	  --qemu "$(FAULT_EXEC_FETCH_QEMU)" --qemu-binary "$(FAULT_EXEC_FETCH_QEMU_BINARY)" \
	  --output "$(FAULT_EXEC_FETCH_OUTPUT)"

verify-disk-init-fault-controls-exec-fetch:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_exec_fetch.py \
	  --verify-report "$(FAULT_EXEC_FETCH_OUTPUT)/report.json"
