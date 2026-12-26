# SPDX-License-Identifier: GPL-2.0-only
# Explicit runtime102 ownership for the original ioctl/cloexec host caller.
PYTHON ?= python3
FAULT_CLOEXEC_RUNTIME_REPORT ?=
FAULT_CLOEXEC_LINUX_REFERENCE_REPORT ?=
FAULT_CLOEXEC_OUTPUT ?= build/disk-init-fault-controls-cloexec-caller

.PHONY: test-disk-init-fault-controls-cloexec-unit test-disk-init-fault-controls-cloexec-caller verify-disk-init-fault-controls-cloexec-caller

test-disk-init-fault-controls-cloexec-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_cloexec.py

test-disk-init-fault-controls-cloexec-caller:
	$(PYTHON) -I -S -B tests/test_host_disk_init_fault_controls_cloexec.py \
	  --runtime-report "$(FAULT_CLOEXEC_RUNTIME_REPORT)" \
	  --linux-reference-report "$(FAULT_CLOEXEC_LINUX_REFERENCE_REPORT)" \
	  --output "$(FAULT_CLOEXEC_OUTPUT)"

verify-disk-init-fault-controls-cloexec-caller:
	$(PYTHON) -I -S -B tests/test_host_disk_init_fault_controls_cloexec.py \
	  --verify-report "$(FAULT_CLOEXEC_OUTPUT)/report.json"
