# Native read/write with the complete canonical state and executable pin.
NATIVE_VFS_EXEC_IO_HOST_OUTPUT ?= build/native-vfs-exec-io-host
NATIVE_VFS_EXEC_IO_GUEST_OUTPUT ?= build/native-vfs-exec-io-guest
NATIVE_VFS_EXEC_IO_V2_GUEST_OUTPUT ?= build/native-vfs-exec-io-v2-guest

.PHONY: test-vfs-exec-io-syscalls test-guest-native-vfs-exec-io-syscalls test-guest-native-vfs-exec-io-v2-syscalls
test-vfs-exec-io-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_exec_io_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --output "$(NATIVE_VFS_EXEC_IO_HOST_OUTPUT)"

test-guest-native-vfs-exec-io-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_exec_io_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_EXEC_IO_GUEST_OUTPUT)"

test-guest-native-vfs-exec-io-v2-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_exec_io_v2_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_EXEC_IO_V2_GUEST_OUTPUT)"
