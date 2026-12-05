# Canonical O_TRUNC compound inode and FD/OFD publication with Linux ordering.
.PHONY: test-guest-open-otrunc-native test-guest-open-otrunc test-guest-open-otrunc-native-entry
test-guest-open-otrunc-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/guest-open-otrunc-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_open_otrunc_native.py "$(HEPTA_COMPILER)" "$$out/native"; \
	cp "$$out/native/report.json" build/guest-open-otrunc-native-report.json

test-guest-open-otrunc: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_open_otrunc.py "$(HEPTA_COMPILER)"
	$(PYTHON) -I -S -B tests/test_guest_open_otrunc.py "$(QEMU)"

test-guest-open-otrunc-native-entry: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_open_otrunc.py "$(HEPTA_COMPILER)" --native-entry-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_guest_open_otrunc.py "$(QEMU)"

test: test-guest-open-otrunc-native test-guest-open-otrunc
