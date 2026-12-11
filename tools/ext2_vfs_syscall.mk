# Actual disk imports consumed through native raw SYSCALL and existing VFS owners.
NATIVE_EXT2_VFS_SYSCALL_OUTPUT ?= build/native-ext2-vfs-syscall

.PHONY: test-native-ext2-vfs-syscall
test-native-ext2-vfs-syscall:
	$(PYTHON) -B tests/test_x86_ext2_vfs_syscall.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --user-frame-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_EXT2_VFS_SYSCALL_OUTPUT)"
