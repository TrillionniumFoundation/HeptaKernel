# Explicit runtime102 evidence; original provider/consumer validators stay intact.
PYTHON ?= python3
FAULT_CONTROLS_STAT_METADATA_RUNTIME_REPORT ?=
FAULT_CONTROLS_STAT_METADATA_OUTPUT ?= build/disk-init-fault-controls-stat-metadata
FAULT_CONTROLS_STAT_METADATA_TIMEOUT ?= 1800

.PHONY: test-disk-init-fault-controls-stat-metadata test-disk-init-fault-controls-stat-metadata-readback
test-disk-init-fault-controls-stat-metadata:
	$(PYTHON) -I -S -B tests/test_host_disk_init_fault_controls_stat_metadata.py \
	  --runtime-report "$(FAULT_CONTROLS_STAT_METADATA_RUNTIME_REPORT)" \
	  --core-compiler "$(HEPTA_COMPILER)" --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --timeout "$(FAULT_CONTROLS_STAT_METADATA_TIMEOUT)" --output "$(FAULT_CONTROLS_STAT_METADATA_OUTPUT)"

test-disk-init-fault-controls-stat-metadata-readback:
	$(PYTHON) -I -S -B tests/test_host_disk_init_fault_controls_stat_metadata.py \
	  --verify-report "$(FAULT_CONTROLS_STAT_METADATA_OUTPUT)/report.json"
