# A program loaded from actual ext2 ELF bytes enters the native resident VFS.
NATIVE_EXT2_VFS_DISK_EXEC_OUTPUT ?= build/native-ext2-vfs-disk-exec

.PHONY: test-native-ext2-vfs-disk-exec
test-native-ext2-vfs-disk-exec:
	$(PYTHON) -B tests/test_x86_ext2_vfs_disk_exec.py $(EXT2_VFS_BRIDGE_COMPILERS) \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_EXT2_VFS_DISK_EXEC_OUTPUT)"
