# Independent SWAPGS-first raw 64-bit SYSCALL capture and full user return.
HEPTA_SYSCALL_CAPTURE_COMPILER_DIR ?= .toolchain/syscall-capture-compiler
HEPTA_SYSCALL_CAPTURE_UPSTREAM_ROOT ?= .upstream/hepta-kernel
NATIVE_SYSCALL_CAPTURE_OUTPUT ?= build/native-syscall-capture
QEMU_BINARY ?=

.PHONY: bootstrap-hia-syscall-capture test-x86-syscall-capture
bootstrap-hia-syscall-capture:
	$(PYTHON) -B tools/bootstrap_hia_syscall_capture.py --root "$(HEPTA_SYSCALL_CAPTURE_UPSTREAM_ROOT)" --base-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --output "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)"

test-x86-syscall-capture:
	$(PYTHON) -B tests/test_x86_syscall_capture.py --compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" --user-frame-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" --upstream-root "$(HEPTA_SYSCALL_CAPTURE_UPSTREAM_ROOT)" --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) --output "$(NATIVE_SYSCALL_CAPTURE_OUTPUT)"
