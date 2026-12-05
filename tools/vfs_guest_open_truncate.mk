# Canonical shared-inode ftruncate, retaining every independent OFD cursor.
.PHONY: test-guest-open-truncate-native test-guest-open-truncate test-guest-open-truncate-native-entry
test-guest-open-truncate-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/guest-open-truncate-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_open_truncate_native.py "$(HEPTA_COMPILER)" "$$out/native"; \
	cp "$$out/native/report.json" build/guest-open-truncate-native-report.json

test-guest-open-truncate: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_open_truncate.py "$(HEPTA_COMPILER)"
	$(PYTHON) -I -S -B tests/test_guest_open_truncate.py "$(QEMU)"

test-guest-open-truncate-native-entry: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_open_truncate.py "$(HEPTA_COMPILER)" --native-entry-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_guest_open_truncate.py "$(QEMU)"

test: test-guest-open-truncate-native test-guest-open-truncate
