# Separate synchronous borrowed-view import/export compiler and native prelink gate.
HEPTA_LINK_VIEWS_UPSTREAM_ROOT ?= .toolchain/hepta
HEPTA_LINK_VIEWS_COMPILER_DIR ?= .toolchain/link-views-compiler
NATIVE_HIA_LINK_VIEWS_OUTPUT ?= build/native-hia-link-views

.PHONY: bootstrap-hia-link-views test-native-hia-link-views
bootstrap-hia-link-views:
	$(PYTHON) -I -S -B tools/bootstrap_hia_link_views.py \
	  --root "$(HEPTA_LINK_VIEWS_UPSTREAM_ROOT)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --output "$(HEPTA_LINK_VIEWS_COMPILER_DIR)"

test-native-hia-link-views: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_link_views.py \
	  --root "$(HEPTA_LINK_VIEWS_UPSTREAM_ROOT)" \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --scalar-compiler-dir "$(HEPTA_LINK_SCALAR_COMPILER_DIR)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --require-integration --output "$(NATIVE_HIA_LINK_VIEWS_OUTPUT)"
