# Full-u64 native Linux VFS routing over three disjoint root buffers.
HEPTA_LINK_SUBVIEWS_COMPILER_DIR ?= .toolchain/link-subviews-compiler
HEPTA_LINK_DISJOINT_COMPILER_DIR ?= $(dir $(patsubst %/,%,$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)))link-disjoint-compiler
NATIVE_LINUX_VFS_DISPATCH_BUILD_OUTPUT ?= build/native-linux-vfs-dispatch-bundle
NATIVE_LINUX_VFS_DISPATCH_HOST_OUTPUT ?= build/native-linux-vfs-dispatch-host
NATIVE_LINUX_VFS_IOVEC_DISPATCH_HOST_OUTPUT ?= build/native-linux-vfs-iovec-dispatch-host
NATIVE_LINUX_VFS_PREADV_DISPATCH_HOST_OUTPUT ?= build/native-linux-vfs-preadv-dispatch-host

.PHONY: build-linux-vfs-dispatch test-linux-vfs-dispatch test-linux-vfs-iovec-dispatch test-linux-vfs-preadv-dispatch
build-linux-vfs-dispatch: check-compiler | build
	$(PYTHON) -I -S -B tools/build_hia_linux_vfs_dispatch.py \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_LINUX_VFS_DISPATCH_BUILD_OUTPUT)"

test-linux-vfs-dispatch: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_linux_vfs_dispatch.py \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_LINUX_VFS_DISPATCH_HOST_OUTPUT)"

test-linux-vfs-iovec-dispatch: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_linux_vfs_iovec_dispatch.py \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_LINUX_VFS_IOVEC_DISPATCH_HOST_OUTPUT)"

test-linux-vfs-preadv-dispatch: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_linux_vfs_preadv_dispatch.py \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_LINUX_VFS_PREADV_DISPATCH_HOST_OUTPUT)"
