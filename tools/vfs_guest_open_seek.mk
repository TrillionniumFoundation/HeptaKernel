# Native signed 64-bit lseek in the canonical inode / dynamic OFD owner.
.PHONY: test-guest-open-seek-native test-guest-open-seek
test-guest-open-seek-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/guest-open-seek-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_open_seek_native.py "$(HEPTA_COMPILER)" "$$out/native"; \
	cp "$$out/native/report.json" build/guest-open-seek-native-report.json

test-guest-open-seek: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_open_seek.py "$(HEPTA_COMPILER)"
	$(PYTHON) -I -S -B tests/test_guest_open_seek.py "$(QEMU)"

test: test-guest-open-seek-native test-guest-open-seek
