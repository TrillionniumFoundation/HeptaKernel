# Full-u64 native Linux VFS routing over three disjoint root buffers.
HEPTA_LINK_SUBVIEWS_COMPILER_DIR ?= .toolchain/link-subviews-compiler
NATIVE_LINUX_VFS_DISPATCH_BUILD_OUTPUT ?= build/native-linux-vfs-dispatch-bundle
NATIVE_LINUX_VFS_DISPATCH_HOST_OUTPUT ?= build/native-linux-vfs-dispatch-host

.PHONY: build-linux-vfs-dispatch test-linux-vfs-dispatch
build-linux-vfs-dispatch: check-compiler | build
	$(PYTHON) -I -S -B tools/build_hia_linux_vfs_dispatch.py \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_LINUX_VFS_DISPATCH_BUILD_OUTPUT)"

test-linux-vfs-dispatch: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_linux_vfs_dispatch.py \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_LINUX_VFS_DISPATCH_HOST_OUTPUT)"
