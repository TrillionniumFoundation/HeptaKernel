# A separate bounded successor; selection remains explicit in each consumer.
NATIVE_HIA_VIEW_PRELINK32_OUTPUT ?= build/native-hia-view-prelink32

.PHONY: test-native-hia-view-prelink32
test-native-hia-view-prelink32: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_view_prelink32.py \
	  --root "$(HEPTA_LINK_VIEWS_UPSTREAM_ROOT)" \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_HIA_VIEW_PRELINK32_OUTPUT)"
