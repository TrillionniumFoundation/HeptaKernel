# Native HIA implementations and independent Linux string.c comparisons.
HIA_PRIMITIVES_CORE_COMPILER ?= $(HEPTA_COMPILER)
HIA_PRIMITIVES_DISJOINT_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
LINUX_STRING_NATIVE_OUTPUT ?= $(abspath build/linux-string-v1)

.PHONY: test-linux-string-v1-native verify-linux-string-v1-native
test-linux-string-v1-native:
	$(if $(strip $(HIA_PRIMITIVES_CORE_COMPILER)),,$(error Set HIA_PRIMITIVES_CORE_COMPILER))
	$(if $(strip $(HIA_PRIMITIVES_DISJOINT_DIR)),,$(error Set HIA_PRIMITIVES_DISJOINT_DIR))
	$(PYTHON) -I -S -B tests/test_linux_string_v1_native.py \
	  --core-compiler "$(HIA_PRIMITIVES_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(HIA_PRIMITIVES_DISJOINT_DIR)" \
	  --output "$(LINUX_STRING_NATIVE_OUTPUT)"

verify-linux-string-v1-native:
	$(PYTHON) -I -S -B tests/test_linux_string_v1_native.py \
	  --verify-only "$(LINUX_STRING_NATIVE_OUTPUT)/report.json"
