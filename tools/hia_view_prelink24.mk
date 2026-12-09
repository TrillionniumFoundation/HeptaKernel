# Independently locked larger bundle gate; leaves the original profile intact.
NATIVE_HIA_VIEW_PRELINK24_OUTPUT ?= build/native-hia-view-prelink24

.PHONY: test-native-hia-view-prelink24
test-native-hia-view-prelink24: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_view_prelink24.py \
	  --root "$(HEPTA_LINK_VIEWS_UPSTREAM_ROOT)" \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_HIA_VIEW_PRELINK24_OUTPUT)"
