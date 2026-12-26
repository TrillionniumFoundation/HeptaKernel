# Direct unchanged boot-stack consumer after complete runtime102 preflight.
DISK_INIT_FAULT_CONTROLS_BOOT_STACK_OUTPUT ?= build/disk-init-fault-controls-boot-stack
.PHONY: test-disk-init-fault-controls-boot-stack test-disk-init-fault-controls-boot-stack-reader
test-disk-init-fault-controls-boot-stack:
	$(PYTHON) -I -S -B tests/test_host_disk_init_fault_controls_boot_stack.py --runtime-report "$(DISK_INIT_FAULT_CONTROLS_REPORT)" --output "$(DISK_INIT_FAULT_CONTROLS_BOOT_STACK_OUTPUT)"
test-disk-init-fault-controls-boot-stack-reader:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_boot_stack.py
