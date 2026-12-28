# Closed HIA bounded string copying and independent pinned Linux oracle.
HIA_PRIMITIVES_CORE_COMPILER ?= $(HEPTA_COMPILER)
HIA_PRIMITIVES_DISJOINT_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
LINUX_STRSCPY_NATIVE_OUTPUT ?= $(abspath build/linux-strscpy-v1)

.PHONY: test-linux-strscpy-v1-native verify-linux-strscpy-v1-native test-linux-strscpy-v1-replay
test-linux-strscpy-v1-native:
	$(if $(strip $(HIA_PRIMITIVES_CORE_COMPILER)),,$(error Set HIA_PRIMITIVES_CORE_COMPILER))
	$(if $(strip $(HIA_PRIMITIVES_DISJOINT_DIR)),,$(error Set HIA_PRIMITIVES_DISJOINT_DIR))
	$(PYTHON) -I -S -B tests/test_linux_strscpy_v1_native.py \
	  --core-compiler "$(HIA_PRIMITIVES_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(HIA_PRIMITIVES_DISJOINT_DIR)" \
	  --output "$(LINUX_STRSCPY_NATIVE_OUTPUT)"

verify-linux-strscpy-v1-native:
	$(PYTHON) -I -S -B tests/test_linux_strscpy_v1_native.py \
	  --verify-only "$(LINUX_STRSCPY_NATIVE_OUTPUT)/report.json"

test-linux-strscpy-v1-replay:
	$(PYTHON) -I -S -B tests/test_linux_strscpy_v1_replay.py \
	  --report "$(LINUX_STRSCPY_NATIVE_OUTPUT)/report.json"
