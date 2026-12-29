# Real range-CLOEXEC, refused exec and A/B/A publications under native capture.
NATIVE_VFS_REEXEC_CLOSE_RANGE_V1_OUTPUT ?= build/native-vfs-reexec-close-range-v1
NATIVE_VFS_REEXEC_CLOSE_RANGE_V1_REPLAY ?= $(NATIVE_VFS_REEXEC_CLOSE_RANGE_V1_OUTPUT)/saved-replay.json

.PHONY: test-guest-native-vfs-reexec-close-range-v1 replay-guest-native-vfs-reexec-close-range-v1
test-guest-native-vfs-reexec-close-range-v1: check-compiler | build
	$(if $(strip $(QEMU_BINARY)),,$(error Set QEMU_BINARY to the admitted executable behind QEMU))
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_reexec_close_range_v1.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(QEMU_BINARY)" \
	  --output "$(NATIVE_VFS_REEXEC_CLOSE_RANGE_V1_OUTPUT)"

replay-guest-native-vfs-reexec-close-range-v1:
	$(PYTHON) -I -S -B tests/replay_guest_native_vfs_reexec_close_range_v1.py \
	  --report "$(NATIVE_VFS_REEXEC_CLOSE_RANGE_V1_OUTPUT)/report.json" \
	  --output "$(NATIVE_VFS_REEXEC_CLOSE_RANGE_V1_REPLAY)" --controls
