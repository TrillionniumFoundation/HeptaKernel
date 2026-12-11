# One native HIA call composes the existing resident VFS owners.
NATIVE_EXT2_VFS_BRIDGE_HOST_OUTPUT ?= build/native-ext2-vfs-bridge-host
NATIVE_EXT2_VFS_BRIDGE_OUTPUT ?= build/native-ext2-vfs-bridge

EXT2_VFS_BRIDGE_COMPILERS = \
  --core-compiler "$(HEPTA_COMPILER)" \
  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
  --user-frame-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)"

.PHONY: test-native-ext2-vfs-bridge-host test-native-ext2-vfs-bridge
test-native-ext2-vfs-bridge-host:
	$(PYTHON) -B tests/test_ext2_vfs_bridge.py $(EXT2_VFS_BRIDGE_COMPILERS) \
	  --output "$(NATIVE_EXT2_VFS_BRIDGE_HOST_OUTPUT)"

test-native-ext2-vfs-bridge:
	$(PYTHON) -B tests/test_x86_ext2_vfs_bridge.py $(EXT2_VFS_BRIDGE_COMPILERS) \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_EXT2_VFS_BRIDGE_OUTPUT)"
