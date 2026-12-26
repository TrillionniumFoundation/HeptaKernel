# SPDX-License-Identifier: GPL-2.0-only
# Explicit verified candidate cache; the default runtime profile is unchanged.
PYTHON ?= python3
FAULT_CONTROLS_BASELINE_REPORT ?=
FAULT_CONTROLS_COMPILER_DIR ?=
FAULT_CONTROLS_CACHE ?=
FAULT_CONTROLS_REPORT ?=

.PHONY: disk-init-fault-controls-cache disk-init-fault-controls-cache-verify disk-init-fault-controls-cache-unit

disk-init-fault-controls-cache:
	@test -n "$(FAULT_CONTROLS_BASELINE_REPORT)" -a -n "$(FAULT_CONTROLS_COMPILER_DIR)" -a -n "$(FAULT_CONTROLS_CACHE)" || { echo "Set FAULT_CONTROLS_BASELINE_REPORT, FAULT_CONTROLS_COMPILER_DIR and FAULT_CONTROLS_CACHE"; exit 2; }
	$(PYTHON) -I -S -B tools/ensure_disk_init_fault_controls_runtime.py --baseline-report "$(FAULT_CONTROLS_BASELINE_REPORT)" --compiler-dir "$(FAULT_CONTROLS_COMPILER_DIR)" --output "$(FAULT_CONTROLS_CACHE)"

disk-init-fault-controls-cache-verify:
	@test -n "$(FAULT_CONTROLS_REPORT)" || { echo "Set FAULT_CONTROLS_REPORT"; exit 2; }
	$(PYTHON) -I -S -B tools/ensure_disk_init_fault_controls_runtime.py --runtime-report "$(FAULT_CONTROLS_REPORT)"

disk-init-fault-controls-cache-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_cache.py
