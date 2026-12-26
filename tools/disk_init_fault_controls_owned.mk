# SPDX-License-Identifier: GPL-2.0-only
# Additive original owned-buffer consumers; no default runtime selection.
PYTHON ?= python3
FAULT_OWNED_RUNTIME_REPORT ?=
FAULT_OWNED_QEMU ?=
FAULT_OWNED_QEMU_BINARY ?=
FAULT_OWNED_OUTPUT ?= build/disk-init-fault-controls-owned20

.PHONY: test-disk-init-fault-controls-owned-unit test-disk-init-fault-controls-owned verify-disk-init-fault-controls-owned

test-disk-init-fault-controls-owned-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_owned.py

test-disk-init-fault-controls-owned:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_owned.py \
	  --runtime-report "$(FAULT_OWNED_RUNTIME_REPORT)" \
	  --qemu "$(FAULT_OWNED_QEMU)" --qemu-binary "$(FAULT_OWNED_QEMU_BINARY)" \
	  --output "$(FAULT_OWNED_OUTPUT)"

verify-disk-init-fault-controls-owned:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_owned.py \
	  --verify-report "$(FAULT_OWNED_OUTPUT)/report.json"
