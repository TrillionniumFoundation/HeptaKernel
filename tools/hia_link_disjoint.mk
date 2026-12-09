# Separately locked, statically disjoint sibling views retain HIALVW01.
HEPTA_LINK_DISJOINT_UPSTREAM_ROOT ?= $(HEPTA_LINK_SUBVIEWS_UPSTREAM_ROOT)
HEPTA_LINK_DISJOINT_COMPILER_DIR ?= $(dir $(patsubst %/,%,$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)))link-disjoint-compiler
NATIVE_HIA_LINK_DISJOINT_OUTPUT ?= build/native-hia-link-disjoint
NATIVE_HIA_LINK_DISJOINT_COMPOSITION_SOURCE ?=

.PHONY: bootstrap-hia-link-disjoint test-native-hia-link-disjoint
bootstrap-hia-link-disjoint:
	$(PYTHON) -I -S -B tools/bootstrap_hia_link_disjoint.py \
	  --root "$(HEPTA_LINK_DISJOINT_UPSTREAM_ROOT)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --output "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)"

test-native-hia-link-disjoint: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_link_disjoint.py \
	  --root "$(HEPTA_LINK_DISJOINT_UPSTREAM_ROOT)" \
	  --compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  $(if $(NATIVE_HIA_LINK_DISJOINT_COMPOSITION_SOURCE),--composition-source "$(NATIVE_HIA_LINK_DISJOINT_COMPOSITION_SOURCE)") \
	  --output "$(NATIVE_HIA_LINK_DISJOINT_OUTPUT)"
