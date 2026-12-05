# Separate RF-preserving raw CPL0 integer interrupt contract.
HEPTA_KERNEL_RF_COMPILER_DIR ?= .toolchain/kernel-rf-compiler
HEPTA_KERNEL_RF_UPSTREAM_ROOT ?= .upstream/hepta-kernel
NATIVE_KERNEL_RF_OUTPUT ?= build/native-kernel-rf-irq

.PHONY: bootstrap-hia-kernel-rf test-x86-kernel-rf-irq
bootstrap-hia-kernel-rf:
	$(PYTHON) -B tools/bootstrap_hia_kernel_rf.py --root "$(HEPTA_KERNEL_RF_UPSTREAM_ROOT)" --base-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --output "$(HEPTA_KERNEL_RF_COMPILER_DIR)"

test-x86-kernel-rf-irq:
	$(PYTHON) -B tests/test_x86_kernel_rf_irq.py --compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" --qemu "$(QEMU)" --output "$(NATIVE_KERNEL_RF_OUTPUT)/frames"
	$(PYTHON) -B tests/test_x86_kernel_rf_controls.py --compiler-dir "$(HEPTA_KERNEL_RF_COMPILER_DIR)" --upstream-root "$(HEPTA_KERNEL_RF_UPSTREAM_ROOT)" --qemu "$(QEMU)" --output "$(NATIVE_KERNEL_RF_OUTPUT)/controls"
