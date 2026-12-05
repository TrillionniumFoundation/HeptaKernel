# Canonical OFD dup2/dup3 replacement and final-reference reclamation.
.PHONY: test-guest-open-replace-native test-guest-open-replace test-guest-open-replace-native-entry
test-guest-open-replace-native: check-compiler | build
	@set -eu; out=$$(mktemp -d build/guest-open-replace-native.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_open_replace_native.py "$(HEPTA_COMPILER)" "$$out/native"; \
	cp "$$out/native/report.json" build/guest-open-replace-native-report.json

test-guest-open-replace: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_open_replace.py "$(HEPTA_COMPILER)"
	$(PYTHON) -I -S -B tests/test_guest_open_replace.py "$(QEMU)"

test-guest-open-replace-native-entry: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_open_replace.py "$(HEPTA_COMPILER)" --native-entry-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_guest_open_replace.py "$(QEMU)"

test: test-guest-open-replace-native test-guest-open-replace
