# Actual external IRQ0 through the separate RF-preserving native entry.
NATIVE_KERNEL_RF_PIT_OUTPUT ?= build/native-kernel-rf-pit

.PHONY: test-x86-kernel-rf-pit
test-x86-kernel-rf-pit:
	$(PYTHON) -B tests/test_x86_kernel_rf_pit.py --compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" --qemu "$(QEMU)" --output "$(NATIVE_KERNEL_RF_PIT_OUTPUT)"
