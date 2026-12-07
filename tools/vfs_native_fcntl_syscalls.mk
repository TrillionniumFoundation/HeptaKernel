# Native F_SETFD saved-register orchestration, real SYSCALL and real exec effects.
NATIVE_VFS_FCNTL_HOST_OUTPUT ?= build/native-vfs-fcntl-host
NATIVE_VFS_FCNTL_GUEST_OUTPUT ?= build/native-vfs-fcntl-guest
NATIVE_VFS_FCNTL_EXEC_OUTPUT ?= build/native-vfs-fcntl-exec

.PHONY: test-vfs-fcntl-syscalls test-guest-native-vfs-fcntl-syscalls test-guest-native-vfs-fcntl-exec
test-vfs-fcntl-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_fcntl_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$(NATIVE_VFS_FCNTL_HOST_OUTPUT)"

test-guest-native-vfs-fcntl-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_fcntl_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_FCNTL_GUEST_OUTPUT)"

test-guest-native-vfs-fcntl-exec: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_fcntl_exec.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_FCNTL_EXEC_OUTPUT)"
