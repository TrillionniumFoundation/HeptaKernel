# Bounded readv/writev: native composition plus actual full-register CPL3 returns.
.PHONY: test-vfs-iovec-native test-guest-open-iov-native-return
test-vfs-iovec-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/vfs-iovec-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_vfs_iovec_native.py "$(HEPTA_COMPILER)" "$$out"; \
	cp "$$out/report.json" build/vfs-iovec-native-report.json

test-guest-open-iov-native-return: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_open_iov.py "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --return-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)"
	@set -eu; out=$$(mktemp -d build/guest-open-iov-native-return.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_open_iov.py "$(QEMU)" "$$out"; \
	cp "$$out/report.json" build/guest-open-iov-native-return-report.json
