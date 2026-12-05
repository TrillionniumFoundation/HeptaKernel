# Complete canonical VFS programs through the qualified full user-frame terminal.
HEPTA_USER_FRAME_COMPILER_DIR ?= build/hia-user-frame-compiler
.PHONY: test-guest-native-vfs-return
test-guest-native-vfs-return: check-compiler build/boot-cases.bin
	@set -eu; out=$$(mktemp -d build/guest-native-vfs-return.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_return.py \
	  --compiler "$(HEPTA_COMPILER)" --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --return-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" --qemu "$(QEMU)" --output "$$out/run"; \
	cp "$$out/run/report.json" build/guest-native-vfs-return-report.json
