# Checked invocation layer; the released bootstrap remains byte-identical.
HEPTA_KERNEL_UPSTREAM_ROOT ?= .toolchain/hepta-kernel
HEPTA_KERNEL_COMPILER_DIR ?= .toolchain/kernel-compiler

.PHONY: bootstrap-hia-kernel test-hia-kernel-bootstrap-preflight
bootstrap-hia-kernel:
	$(PYTHON) -I -S -B tools/bootstrap_hia_kernel_checked.py \
		--root "$(HEPTA_KERNEL_UPSTREAM_ROOT)" --output "$(HEPTA_KERNEL_COMPILER_DIR)"

test-hia-kernel-bootstrap-preflight:
	$(PYTHON) -I -S -B tests/test_hia_kernel_bootstrap_preflight.py
