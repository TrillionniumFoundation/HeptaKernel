# Independent common Linux syscall-number snapshot for the raw file-exec profile.
NATIVE_LINUX_VFS_ENTRY_HOST_OUTPUT ?= build/native-linux-vfs-entry-host
NATIVE_LINUX_VFS_ENTRY_GUEST_OUTPUT ?= build/native-linux-vfs-entry-guest

.PHONY: test-linux-vfs-entry-snapshot test-guest-native-linux-vfs-entry
test-linux-vfs-entry-snapshot: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_linux_vfs_entry_snapshot.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$(NATIVE_LINUX_VFS_ENTRY_HOST_OUTPUT)"

test-guest-native-linux-vfs-entry: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_linux_vfs_entry.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_LINUX_VFS_ENTRY_GUEST_OUTPUT)"
