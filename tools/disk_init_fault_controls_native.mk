# SPDX-License-Identifier: GPL-2.0-only
# Original ordinary-native mains with explicit runtime102 whole-object binding.
PYTHON ?= python3
FAULT_NATIVE_RUNTIME_REPORT ?=
FAULT_NATIVE_OUTPUT ?= build/disk-init-fault-controls-native15
FAULT_RETAINED_CAMPAIGN_REPORT ?=
FAULT_RETAINED_OUTPUT ?= build/disk-init-fault-controls-retained-native8

.PHONY: test-disk-init-fault-controls-native-unit test-disk-init-fault-controls-native verify-disk-init-fault-controls-native

test-disk-init-fault-controls-native-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_native.py

test-disk-init-fault-controls-native:
	$(PYTHON) -I -S -B tests/test_host_disk_init_fault_controls_native.py \
	  --runtime-report "$(FAULT_NATIVE_RUNTIME_REPORT)" --output "$(FAULT_NATIVE_OUTPUT)"

verify-disk-init-fault-controls-native:
	$(PYTHON) -I -S -B tests/test_host_disk_init_fault_controls_native.py \
	  --verify-report "$(FAULT_NATIVE_OUTPUT)/report.json"

.PHONY: test-disk-init-fault-controls-retained-native-unit replay-disk-init-fault-controls-retained-native verify-disk-init-fault-controls-retained-native

test-disk-init-fault-controls-retained-native-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_retained_native.py
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_retained_objects.py
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_retained_start.py

replay-disk-init-fault-controls-retained-native:
	$(PYTHON) -I -S -B tests/test_saved_disk_init_fault_controls_native.py \
	  --runtime-report "$(FAULT_NATIVE_RUNTIME_REPORT)" \
	  --campaign-report "$(FAULT_RETAINED_CAMPAIGN_REPORT)" --output "$(FAULT_RETAINED_OUTPUT)"

verify-disk-init-fault-controls-retained-native:
	$(PYTHON) -I -S -B tests/test_saved_disk_init_fault_controls_native.py \
	  --verify-report "$(FAULT_RETAINED_OUTPUT)/report.json"
