# Native pread64/pwrite64 with the complete canonical state and executable pin.
NATIVE_VFS_EXEC_PIO_HOST_OUTPUT ?= build/native-vfs-exec-pio-host
NATIVE_VFS_EXEC_PIO_GUEST_OUTPUT ?= build/native-vfs-exec-pio-guest
NATIVE_VFS_EXEC_OPEN_PIO_GUEST_OUTPUT ?= build/native-vfs-exec-open-pio-guest

.PHONY: test-vfs-exec-pio-syscalls test-guest-native-vfs-exec-pio-syscalls test-guest-native-vfs-exec-open-pio-syscalls
test-vfs-exec-pio-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_exec_pio_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --output "$(NATIVE_VFS_EXEC_PIO_HOST_OUTPUT)"

test-guest-native-vfs-exec-pio-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_exec_pio_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_EXEC_PIO_GUEST_OUTPUT)"

# Both native owners consume the same canonical publication across real exec.
test-guest-native-vfs-exec-open-pio-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_exec_open_pio_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_EXEC_OPEN_PIO_GUEST_OUTPUT)"
