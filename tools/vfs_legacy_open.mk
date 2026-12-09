# Native legacy open through the existing canonical openat owner.
HEPTA_LINK_SUBVIEWS_COMPILER_DIR ?= .toolchain/link-subviews-compiler
HEPTA_LINK_VIEWS_COMPILER_DIR ?= .toolchain/link-views-compiler
NATIVE_VFS_LEGACY_OPEN_HOST_OUTPUT ?= build/native-vfs-legacy-open-host
NATIVE_VFS_LEGACY_OPEN_BUILD_OUTPUT ?= build/native-vfs-legacy-open-bundle

.PHONY: build-vfs-legacy-open test-vfs-legacy-open
build-vfs-legacy-open: check-compiler | build
	$(PYTHON) -I -S -B tools/build_hia_vfs_legacy_open.py \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_VFS_LEGACY_OPEN_BUILD_OUTPUT)"

test-vfs-legacy-open: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_vfs_legacy_open.py \
	  --compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_VFS_LEGACY_OPEN_HOST_OUTPUT)"

NATIVE_VFS_LEGACY_OPEN_GUEST_OUTPUT ?= build/native-vfs-legacy-open-guest
.PHONY: test-guest-native-vfs-legacy-open
test-guest-native-vfs-legacy-open: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_legacy_open.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --link-views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --link-subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --qemu "$(QEMU)" \
	  $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_LEGACY_OPEN_GUEST_OUTPUT)"
