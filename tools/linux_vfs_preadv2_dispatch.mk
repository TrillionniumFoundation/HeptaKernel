# Native positional-v2 calls and legacy layouts through the common VFS entry.
NATIVE_LINUX_VFS_PREADV2_DISPATCH_HOST_OUTPUT ?= build/native-linux-vfs-preadv2-dispatch-host

.PHONY: test-linux-vfs-preadv2-dispatch
test-linux-vfs-preadv2-dispatch: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_linux_vfs_preadv2_dispatch.py \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_LINUX_VFS_PREADV2_DISPATCH_HOST_OUTPUT)"
