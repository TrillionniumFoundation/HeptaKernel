# SPDX-License-Identifier: GPL-2.0-only
# The native campaign requires a fresh output directory and a qualified compiler.
FAULT_CONTROLS_NATIVE_OUT ?= build/native-disk-init-fault-controls
FAULT_CONTROLS_SAVED_CONTROLS_OUT ?= build/native-disk-init-fault-controls-saved-controls

.PHONY: test-disk-init-fault-controls-native test-disk-init-fault-controls-stack test-disk-init-fault-controls-saved test-disk-init-fault-controls-saved-controls

test-disk-init-fault-controls-native:
	$(PYTHON) -I -B tests/disk_init_fault_controls_native.py --root "$(CURDIR)" --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --output "$(FAULT_CONTROLS_NATIVE_OUT)" --qemu "$(QEMU)"

test-disk-init-fault-controls-stack:
	$(PYTHON) -I -S -B tests/test_disk_init_fault_controls_stack.py --helper-object "$(FAULT_CONTROLS_NATIVE_OUT)/fault-controls.o"

test-disk-init-fault-controls-saved:
	$(PYTHON) -I -B tests/disk_init_fault_controls_native.py --output "$(FAULT_CONTROLS_NATIVE_OUT)" --verify-saved

test-disk-init-fault-controls-saved-controls:
	$(PYTHON) -I -B tests/disk_init_fault_controls_saved_controls.py --campaign "$(FAULT_CONTROLS_NATIVE_OUT)" --output "$(FAULT_CONTROLS_SAVED_CONTROLS_OUT)"
