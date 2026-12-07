# Native raw LSTAR entry and return for the six canonical VFS guest profiles.
NATIVE_VFS_SYSCALL_CAPTURE_OUTPUT ?= build/native-vfs-syscall-capture

.PHONY: test-vfs-syscall-frame test-guest-native-vfs-capture
test-vfs-syscall-frame: check-compiler | build
	@set -eu; out=$$(mktemp -d build/vfs-syscall-frame.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_x86_vfs_syscall_frame.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$$out/run"; \
	cp "$$out/run/report.json" build/vfs-syscall-frame-report.json

test-guest-native-vfs-capture: check-compiler | build
	$(PYTHON) -B tests/test_guest_native_syscall_capture.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_SYSCALL_CAPTURE_OUTPUT)"
