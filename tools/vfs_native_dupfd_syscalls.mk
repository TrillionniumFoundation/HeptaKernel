# Native F_DUPFD/F_DUPFD_CLOEXEC canonical publication and real exec effects.
NATIVE_VFS_DUPFD_HOST_OUTPUT ?= build/native-vfs-dupfd-host
NATIVE_VFS_DUPFD_GUEST_OUTPUT ?= build/native-vfs-dupfd-guest
NATIVE_VFS_DUPFD_EXEC_OUTPUT ?= build/native-vfs-dupfd-exec

.PHONY: test-vfs-dupfd-syscalls test-guest-native-vfs-dupfd-syscalls test-guest-native-vfs-dupfd-exec
test-vfs-dupfd-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_dupfd_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$(NATIVE_VFS_DUPFD_HOST_OUTPUT)"

test-guest-native-vfs-dupfd-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_dupfd_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_DUPFD_GUEST_OUTPUT)"

test-guest-native-vfs-dupfd-exec: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_dupfd_exec.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_DUPFD_EXEC_OUTPUT)"
