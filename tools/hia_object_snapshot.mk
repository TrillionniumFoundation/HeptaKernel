# Keep the native gate and GNU linker on the same immutable object bytes.
HIA_OBJECT_SNAPSHOT_OUTPUT ?= build/hia-object-snapshot

.PHONY: test-hia-object-snapshot
test-hia-object-snapshot: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_object_snapshot.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(HIA_OBJECT_SNAPSHOT_OUTPUT)"
