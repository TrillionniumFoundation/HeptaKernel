# Exact-root common-router qualification for regular-file FIONREAD.
NATIVE_VFS_FIONREAD_DISPATCH_OUTPUT ?= build/native-vfs-fionread-dispatch

.PHONY: test-hia-vfs-fionread-dispatch
test-hia-vfs-fionread-dispatch: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_linux_vfs_fionread_dispatch.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --views "$(HEPTA_LINK_VIEWS_COMPILER_DIR)/compiler-rebuilt-2" \
	  --subviews "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)/compiler-rebuilt-2" \
	  --disjoint "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)/compiler-rebuilt-2" \
	  --output "$(NATIVE_VFS_FIONREAD_DISPATCH_OUTPUT)"
