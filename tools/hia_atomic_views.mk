# Independent shared atomic capability and contract-2 prelink gate.
HEPTA_ATOMIC_VIEWS_UPSTREAM_ROOT ?= $(HEPTA_LINK_VIEWS_UPSTREAM_ROOT)
HEPTA_ATOMIC_VIEWS_COMPILER_DIR ?= .toolchain/atomic-views-compiler
NATIVE_HIA_ATOMIC_VIEWS_OUTPUT ?= build/native-hia-atomic-views

.PHONY: bootstrap-hia-atomic-views test-native-hia-atomic-views
bootstrap-hia-atomic-views:
	$(PYTHON) -I -S -B tools/bootstrap_hia_atomic_views.py \
	  --root "$(HEPTA_ATOMIC_VIEWS_UPSTREAM_ROOT)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --output "$(HEPTA_ATOMIC_VIEWS_COMPILER_DIR)"

test-native-hia-atomic-views: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_atomic_views.py \
	  --root "$(HEPTA_ATOMIC_VIEWS_UPSTREAM_ROOT)" \
	  --compiler-dir "$(HEPTA_ATOMIC_VIEWS_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_HIA_ATOMIC_VIEWS_OUTPUT)"
