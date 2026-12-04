# Native namespace + canonical inode/dynamic OFD ownership through real CPL3.
.PHONY: test-guest-open-native test-guest-open
test-guest-open-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/guest-open-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_open_native.py "$(HEPTA_COMPILER)" "$$out/native"; \
	cp "$$out/native/report.json" build/guest-open-native-report.json

test-guest-open: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_open.py "$(HEPTA_COMPILER)"
	$(PYTHON) -I -S -B tests/test_guest_open.py "$(QEMU)"

test: test-guest-open-native test-guest-open
