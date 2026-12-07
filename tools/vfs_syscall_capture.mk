# Direct native SCE capture joined to the bounded canonical VFS/iovec pipeline.
HEPTA_SYSCALL_CAPTURE_COMPILER_DIR ?= .toolchain/syscall-capture-compiler
QEMU_BINARY ?=
.PHONY: test-vfs-syscall-capture-native test-guest-vfs-syscall-capture
test-vfs-syscall-capture-native: check-compiler
	@set -eu; out=$$(mktemp -d build/vfs-syscall-capture-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_vfs_syscall_capture_native.py --compiler "$(HEPTA_COMPILER)" --output "$$out"; \
	cp "$$out/report.json" build/vfs-syscall-capture-native-report.json

test-guest-vfs-syscall-capture: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_vfs_syscall_capture.py "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)"
	@set -eu; out=$$(mktemp -d build/guest-vfs-syscall-capture.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_vfs_syscall_capture.py "$(QEMU)" "$$out" \
	  $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",); \
	cp "$$out/report.json" build/guest-vfs-syscall-capture-report.json
