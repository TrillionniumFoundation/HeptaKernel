# Native read/write coordination over one already mapped 4096-byte user window.
NATIVE_VFS_IO_HOST_OUTPUT ?= build/native-vfs-io-host
NATIVE_VFS_IO_GUEST_OUTPUT ?= build/native-vfs-io-guest

.PHONY: test-vfs-io-syscalls test-guest-native-vfs-io-syscalls
test-vfs-io-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_io_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$(NATIVE_VFS_IO_HOST_OUTPUT)"

test-guest-native-vfs-io-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_io_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_IO_GUEST_OUTPUT)"
