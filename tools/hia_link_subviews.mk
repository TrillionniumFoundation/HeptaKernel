# Separate checked subviews retain the existing synchronous borrowed-view ABI.
HEPTA_LINK_SUBVIEWS_UPSTREAM_ROOT ?= $(HEPTA_LINK_VIEWS_UPSTREAM_ROOT)
HEPTA_LINK_SUBVIEWS_COMPILER_DIR ?= .toolchain/link-subviews-compiler
NATIVE_HIA_LINK_SUBVIEWS_OUTPUT ?= build/native-hia-link-subviews

.PHONY: bootstrap-hia-link-subviews test-native-hia-link-subviews
bootstrap-hia-link-subviews:
	$(PYTHON) -I -S -B tools/bootstrap_hia_link_subviews.py \
	  --root "$(HEPTA_LINK_SUBVIEWS_UPSTREAM_ROOT)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --output "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)"

test-native-hia-link-subviews: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_link_subviews.py \
	  --root "$(HEPTA_LINK_SUBVIEWS_UPSTREAM_ROOT)" \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --require-integration --output "$(NATIVE_HIA_LINK_SUBVIEWS_OUTPUT)"
