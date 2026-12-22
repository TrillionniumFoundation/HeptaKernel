# Separate selected-frame external IRQ return compiler and release admission.
# This fragment is also usable directly: make -f tools/irq_switch.mk TARGET.
PYTHON ?= python3
HEPTA_IRQ_SWITCH_UPSTREAM_ROOT ?= .upstream/hepta-kernel
HEPTA_KERNEL_COMPILER_DIR ?= .toolchain/kernel-compiler
HEPTA_IRQ_USER_COMPILER_DIR ?= .toolchain/irq-user-compiler
HEPTA_IRQ_SWITCH_COMPILER_DIR ?= .toolchain/irq-switch-compiler
NATIVE_IRQ_SWITCH_OUTPUT ?= build/native-irq-switch

.PHONY: check-irq-switch-source bootstrap-hia-irq-switch test-irq-switch-toolchain verify-irq-switch-toolchain

check-irq-switch-source:
	$(PYTHON) -B tests/test_irq_switch_toolchain.py

bootstrap-hia-irq-switch:
	$(PYTHON) -B tools/bootstrap_hia_irq_switch.py --root "$(HEPTA_IRQ_SWITCH_UPSTREAM_ROOT)" --base-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --irq-user-compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" --output "$(HEPTA_IRQ_SWITCH_COMPILER_DIR)"

test-irq-switch-toolchain:
	$(PYTHON) -B tests/test_irq_switch_toolchain.py --compiler-dir "$(HEPTA_IRQ_SWITCH_COMPILER_DIR)" --output "$(NATIVE_IRQ_SWITCH_OUTPUT)/toolchain"

verify-irq-switch-toolchain:
	$(PYTHON) -B -c 'import json, sys; from tools.bootstrap_hia_irq_switch import validate_compiler; print(json.dumps(validate_compiler(sys.argv[1]), sort_keys=True))' "$(HEPTA_IRQ_SWITCH_COMPILER_DIR)"
