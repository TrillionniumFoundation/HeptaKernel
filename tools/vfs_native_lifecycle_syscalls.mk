# Native dup/close register decoding, one-call publication and result selection.
NATIVE_VFS_LIFECYCLE_HOST_OUTPUT ?= build/native-vfs-lifecycle-host
NATIVE_VFS_LIFECYCLE_GUEST_OUTPUT ?= build/native-vfs-lifecycle-guest

.PHONY: test-vfs-lifecycle-syscalls test-guest-native-vfs-lifecycle-syscalls
test-vfs-lifecycle-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_lifecycle_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$(NATIVE_VFS_LIFECYCLE_HOST_OUTPUT)"

test-guest-native-vfs-lifecycle-syscalls: check-compiler | build
	$(PYTHON) -B tests/test_guest_native_vfs_lifecycle_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_LIFECYCLE_GUEST_OUTPUT)"
