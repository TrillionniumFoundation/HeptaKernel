# Native user-span, copy and transactional commit; actual CPL3 composition.
.PHONY: test-guest-io-native test-guest-io
test-guest-io-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/guest-io-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_io_native.py "$(HEPTA_COMPILER)" "$$out/native"; \
	cp "$$out/native/report.json" build/guest-io-native-report.json

test-guest-io: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_io.py "$(HEPTA_COMPILER)"
	$(PYTHON) -I -S -B tests/test_guest_io.py "$(QEMU)"

test: test-guest-io-native test-guest-io

.PHONY: test-guest-pio-native test-guest-pio
test-guest-pio-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/guest-pio-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_pio_native.py "$(HEPTA_COMPILER)" "$$out/native"; \
	cp "$$out/native/report.json" build/guest-pio-native-report.json

test-guest-pio: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_pio.py "$(HEPTA_COMPILER)"
	$(PYTHON) -I -S -B tests/test_guest_pio.py "$(QEMU)"

test: test-guest-pio-native test-guest-pio
