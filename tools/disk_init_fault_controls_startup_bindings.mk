# Explicit actual-image startup binding campaign and independent saved replay.
DISK_INIT_FAULT_CONTROLS_STARTUP_OUTPUT ?= build/disk-init-fault-controls-startup8
DISK_INIT_FAULT_CONTROLS_STARTUP_REPORT ?= $(DISK_INIT_FAULT_CONTROLS_STARTUP_OUTPUT)/report.json

.PHONY: test-disk-init-fault-controls-startup-source test-disk-init-fault-controls-startup-bindings verify-disk-init-fault-controls-startup-bindings
test-disk-init-fault-controls-startup-source:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_startup_bindings.py

test-disk-init-fault-controls-startup-bindings:
	$(if $(strip $(DISK_INIT_FAULT_CONTROLS_REPORT)),,$(error Set DISK_INIT_FAULT_CONTROLS_REPORT to the original qualified fault-controls build report))
	$(PYTHON) -I -S -B tests/test_host_disk_init_fault_controls_startup_bindings.py \
	  --runtime-report "$(DISK_INIT_FAULT_CONTROLS_REPORT)" \
	  --output "$(DISK_INIT_FAULT_CONTROLS_STARTUP_OUTPUT)"

verify-disk-init-fault-controls-startup-bindings:
	$(PYTHON) -I -S -B tests/test_host_disk_init_fault_controls_startup_bindings.py \
	  --verify-report "$(DISK_INIT_FAULT_CONTROLS_STARTUP_REPORT)"
