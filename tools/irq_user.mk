# Separately qualified direct CPL3 external IRQ capture and same-frame return.
HEPTA_IRQ_USER_UPSTREAM_ROOT ?= .upstream/hepta-kernel
HEPTA_IRQ_USER_COMPILER_DIR ?= .toolchain/irq-user-compiler
NATIVE_IRQ_USER_OUTPUT ?= build/native-irq-user

.PHONY: bootstrap-hia-irq-user test-irq-user-toolchain test-native-irq-user
bootstrap-hia-irq-user:
	$(PYTHON) -B tools/bootstrap_hia_irq_user.py --root "$(HEPTA_IRQ_USER_UPSTREAM_ROOT)" --base-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --output "$(HEPTA_IRQ_USER_COMPILER_DIR)"

test-irq-user-toolchain:
	$(PYTHON) -B tests/test_irq_user_toolchain.py --compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" --output "$(NATIVE_IRQ_USER_OUTPUT)/toolchain"

test-native-irq-user:
	$(PYTHON) -B tests/test_x86_irq_user.py --compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" --user-frame-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" --output "$(NATIVE_IRQ_USER_OUTPUT)/guest"
