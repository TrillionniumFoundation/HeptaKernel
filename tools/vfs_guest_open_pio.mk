# Native positional I/O in the canonical inode / dynamic OFD owner.
.PHONY: test-guest-open-pio-native test-guest-open-pio
test-guest-open-pio-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/guest-open-pio-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_open_pio_native.py "$(HEPTA_COMPILER)" "$$out/native"; \
	cp "$$out/native/report.json" build/guest-open-pio-native-report.json

test-guest-open-pio: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_open_pio.py "$(HEPTA_COMPILER)"
	$(PYTHON) -I -S -B tests/test_guest_open_pio.py "$(QEMU)"

test: test-guest-open-pio-native test-guest-open-pio
