# Explicit initial-UTS graph through real CPL3 SYSCALL and native HIA IRET.
NATIVE_UNAME64_GUEST_OUTPUT ?= build/native-uname64-cpl3-v1

.PHONY: test-guest-native-uname64-v1
test-guest-native-uname64-v1:
	$(PYTHON) -B tests/test_guest_native_uname64.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --user-frame-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_UNAME64_GUEST_OUTPUT)"
