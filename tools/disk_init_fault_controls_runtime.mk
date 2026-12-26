# SPDX-License-Identifier: GPL-2.0-only
# Opt-in only: make -f tools/disk_init_fault_controls_runtime.mk <target>.
# A qualified original101 report and native kernel compiler are explicit inputs.
PYTHON ?= python3
FAULT_CONTROLS_BASELINE_REPORT ?=
FAULT_CONTROLS_COMPILER_DIR ?=
FAULT_CONTROLS_OUTPUT ?=
FAULT_CONTROLS_REPORT ?=

.PHONY: disk-init-fault-controls-runtime-build disk-init-fault-controls-runtime-verify disk-init-fault-controls-runtime-unit

disk-init-fault-controls-runtime-build:
	@test -n "$(FAULT_CONTROLS_BASELINE_REPORT)" -a -n "$(FAULT_CONTROLS_COMPILER_DIR)" -a -n "$(FAULT_CONTROLS_OUTPUT)" || { echo "Set FAULT_CONTROLS_BASELINE_REPORT, FAULT_CONTROLS_COMPILER_DIR and a fresh FAULT_CONTROLS_OUTPUT"; exit 2; }
	$(PYTHON) -I -S -B tools/build_disk_init_fault_controls_runtime.py --baseline-report "$(FAULT_CONTROLS_BASELINE_REPORT)" --compiler-dir "$(FAULT_CONTROLS_COMPILER_DIR)" --output "$(FAULT_CONTROLS_OUTPUT)"

disk-init-fault-controls-runtime-verify:
	@test -n "$(FAULT_CONTROLS_REPORT)" || { echo "Set FAULT_CONTROLS_REPORT"; exit 2; }
	$(PYTHON) -I -S -B tools/build_disk_init_fault_controls_runtime.py --verify-report "$(FAULT_CONTROLS_REPORT)"

disk-init-fault-controls-runtime-unit:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_runtime.py
