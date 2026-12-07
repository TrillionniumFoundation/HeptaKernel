# Native one-call openat with immutable saved-register/namespace transport.
NATIVE_VFS_OPEN_HOST_OUTPUT ?= build/native-vfs-open-host
NATIVE_VFS_OPEN_GUEST_OUTPUT ?= build/native-vfs-open-guest
NATIVE_VFS_OPEN_EXEC_OUTPUT ?= build/native-vfs-open-exec

.PHONY: test-vfs-open-syscalls test-guest-native-vfs-open-syscalls test-guest-native-vfs-open-exec
test-vfs-open-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_open_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --output "$(NATIVE_VFS_OPEN_HOST_OUTPUT)"

test-guest-native-vfs-open-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_open_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_OPEN_GUEST_OUTPUT)"

test-guest-native-vfs-open-exec: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_open_exec.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_OPEN_EXEC_OUTPUT)"
