# One-call native ftruncate over canonical state and the optional exec pin.
NATIVE_VFS_TRUNCATE_HOST_OUTPUT ?= build/native-vfs-truncate-host
NATIVE_VFS_TRUNCATE_GUEST_OUTPUT ?= build/native-vfs-truncate-guest

.PHONY: test-vfs-truncate-syscalls test-guest-native-vfs-truncate-syscalls
test-vfs-truncate-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_truncate_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_VFS_TRUNCATE_HOST_OUTPUT)"

test-guest-native-vfs-truncate-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_truncate_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_TRUNCATE_GUEST_OUTPUT)"
