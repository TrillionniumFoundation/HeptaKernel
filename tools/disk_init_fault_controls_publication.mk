# Explicit runtime102 static publication binding campaign; no default promotion.
DISK_INIT_FAULT_CONTROLS_PUBLICATION_OUTPUT ?= build/disk-init-fault-controls-publication3
.PHONY: test-disk-init-fault-controls-publication test-disk-init-fault-controls-publication-controls
test-disk-init-fault-controls-publication:
	$(PYTHON) -I -S -B tests/test_host_disk_init_fault_controls_publication.py --runtime-report "$(DISK_INIT_FAULT_CONTROLS_REPORT)" --output "$(DISK_INIT_FAULT_CONTROLS_PUBLICATION_OUTPUT)"
test-disk-init-fault-controls-publication-controls:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_publication.py
