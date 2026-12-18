# Native crypto components built with the unchanged Core and disjoint profiles.
HMAC_SHA256_NATIVE_OUTPUT ?= build/hmac-sha256-native
HMAC_SHA256_HOST_OUTPUT ?= build/hmac-sha256-host

.PHONY: native-hmac-sha256 test-native-hmac-sha256 replay-native-hmac-sha256
native-hmac-sha256:
	$(PYTHON) -B tests/hmac_sha256_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(HMAC_SHA256_NATIVE_OUTPUT)"

test-native-hmac-sha256: native-hmac-sha256
	$(PYTHON) -B tests/test_hmac_sha256.py \
	  --native-report "$(HMAC_SHA256_NATIVE_OUTPUT)/report.json" \
	  --output "$(HMAC_SHA256_HOST_OUTPUT)"

replay-native-hmac-sha256:
	$(PYTHON) -B tests/test_hmac_sha256.py --replay "$(HMAC_SHA256_HOST_OUTPUT)"
