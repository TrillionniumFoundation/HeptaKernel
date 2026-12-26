# SPDX-License-Identifier: GPL-2.0-only
# Original ordinary-native mains with explicit runtime102 whole-object binding.
PYTHON ?= python3
FAULT_NATIVE_RUNTIME_REPORT ?=
FAULT_NATIVE_OUTPUT ?= build/disk-init-fault-controls-native15

.PHONY: test-disk-init-fault-controls-native-unit test-disk-init-fault-controls-native verify-disk-init-fault-controls-native

test-disk-init-fault-controls-native-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_native.py

test-disk-init-fault-controls-native:
	$(PYTHON) -I -S -B tests/test_host_disk_init_fault_controls_native.py \
	  --runtime-report "$(FAULT_NATIVE_RUNTIME_REPORT)" --output "$(FAULT_NATIVE_OUTPUT)"

verify-disk-init-fault-controls-native:
	$(PYTHON) -I -S -B tests/test_host_disk_init_fault_controls_native.py \
	  --verify-report "$(FAULT_NATIVE_OUTPUT)/report.json"
