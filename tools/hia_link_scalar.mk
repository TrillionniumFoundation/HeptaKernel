# Separate ordinary-user-space scalar import/export compiler and native prelink gate.
HEPTA_LINK_SCALAR_UPSTREAM_ROOT ?= .toolchain/hepta
HEPTA_LINK_SCALAR_COMPILER_DIR ?= .toolchain/link-scalar-compiler
NATIVE_HIA_SCALAR_LINK_OUTPUT ?= build/native-hia-scalar-link

.PHONY: bootstrap-hia-link-scalar test-native-hia-scalar-link
bootstrap-hia-link-scalar:
	$(PYTHON) -I -S -B tools/bootstrap_hia_link_scalar.py \
	  --root "$(HEPTA_LINK_SCALAR_UPSTREAM_ROOT)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --output "$(HEPTA_LINK_SCALAR_COMPILER_DIR)"

test-native-hia-scalar-link: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_link_scalar.py \
	  --root "$(HEPTA_LINK_SCALAR_UPSTREAM_ROOT)" \
	  --compiler-dir "$(HEPTA_LINK_SCALAR_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --require-integration --output "$(NATIVE_HIA_SCALAR_LINK_OUTPUT)"
