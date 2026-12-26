# SPDX-License-Identifier: GPL-2.0-only
# Test-only alias caller variants; leaves the default runtime profile unchanged.
PYTHON ?= python3
FAULT_ALIAS_RUNTIME_REPORT ?=
FAULT_ALIAS_QEMU ?=
FAULT_ALIAS_QEMU_BINARY ?=
FAULT_ALIAS_OUTPUT ?= build/disk-init-fault-controls-alias4

.PHONY: test-disk-init-fault-controls-alias-unit test-disk-init-fault-controls-alias verify-disk-init-fault-controls-alias

test-disk-init-fault-controls-alias-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_alias.py

test-disk-init-fault-controls-alias:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_alias.py \
	  --runtime-report "$(FAULT_ALIAS_RUNTIME_REPORT)" \
	  --qemu "$(FAULT_ALIAS_QEMU)" --qemu-binary "$(FAULT_ALIAS_QEMU_BINARY)" \
	  --output "$(FAULT_ALIAS_OUTPUT)"

verify-disk-init-fault-controls-alias:
	$(PYTHON) -I -S -B tests/test_guest_disk_init_fault_controls_alias.py \
	  --verify-report "$(FAULT_ALIAS_OUTPUT)/report.json"
