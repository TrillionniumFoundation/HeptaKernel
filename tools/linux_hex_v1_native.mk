HIA_PRIMITIVES_CORE_COMPILER ?= $(HEPTA_COMPILER)
HIA_PRIMITIVES_DISJOINT_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
LINUX_HEX_NATIVE_OUTPUT ?= $(abspath build/linux-hex-v1-native)

.PHONY: test-linux-hex-v1-native verify-linux-hex-v1-native test-linux-hex-v1-native-replay
test-linux-hex-v1-native:
	$(if $(strip $(HIA_PRIMITIVES_CORE_COMPILER)),,$(error Set HIA_PRIMITIVES_CORE_COMPILER))
	$(if $(strip $(HIA_PRIMITIVES_DISJOINT_DIR)),,$(error Set HIA_PRIMITIVES_DISJOINT_DIR))
	$(PYTHON) -I -S -B tests/test_linux_hex_v1_native.py \
	  --core-compiler "$(HIA_PRIMITIVES_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(HIA_PRIMITIVES_DISJOINT_DIR)" \
	  --output "$(LINUX_HEX_NATIVE_OUTPUT)"

verify-linux-hex-v1-native:
	$(PYTHON) -I -S -B tests/test_linux_hex_v1_native.py \
	  --verify-only "$(LINUX_HEX_NATIVE_OUTPUT)/report.json"

test-linux-hex-v1-native-replay:
	$(PYTHON) -I -S -B tests/test_linux_hex_v1_native_replay.py \
	  --report "$(LINUX_HEX_NATIVE_OUTPUT)/report.json"
