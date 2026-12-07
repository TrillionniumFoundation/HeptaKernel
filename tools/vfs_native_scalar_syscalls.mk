# Native lseek/F_GETFD register decoding, owner calls and 64-bit result selection.
NATIVE_VFS_SCALAR_HOST_OUTPUT ?= build/native-vfs-scalar-host
NATIVE_VFS_SCALAR_GUEST_OUTPUT ?= build/native-vfs-scalar-guest

.PHONY: test-vfs-scalar-syscalls test-guest-native-vfs-scalar-syscalls
test-vfs-scalar-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_scalar_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$(NATIVE_VFS_SCALAR_HOST_OUTPUT)"

test-guest-native-vfs-scalar-syscalls: check-compiler | build
	$(PYTHON) -B tests/test_guest_native_vfs_scalar_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_SCALAR_GUEST_OUTPUT)"
