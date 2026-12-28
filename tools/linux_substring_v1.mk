# Native HIA substring search.
HIA_PRIMITIVES_CORE_COMPILER ?= $(HEPTA_COMPILER)
HIA_PRIMITIVES_DISJOINT_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
LINUX_SUBSTRING_NATIVE_OUTPUT ?= $(abspath build/linux-substring-v1)

.PHONY: test-linux-substring-v1-native verify-linux-substring-v1-native test-linux-substring-v1-replay
test-linux-substring-v1-native:
	$(if $(strip $(HIA_PRIMITIVES_CORE_COMPILER)),,$(error Set HIA_PRIMITIVES_CORE_COMPILER))
	$(if $(strip $(HIA_PRIMITIVES_DISJOINT_DIR)),,$(error Set HIA_PRIMITIVES_DISJOINT_DIR))
	$(PYTHON) -I -S -B tests/test_linux_substring_v1_native.py \
	  --core-compiler "$(HIA_PRIMITIVES_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(HIA_PRIMITIVES_DISJOINT_DIR)" \
	  --output "$(LINUX_SUBSTRING_NATIVE_OUTPUT)"

verify-linux-substring-v1-native:
	$(PYTHON) -I -S -B tests/test_linux_substring_v1_native.py \
	  --verify-only "$(LINUX_SUBSTRING_NATIVE_OUTPUT)/report.json"

test-linux-substring-v1-replay:
	$(PYTHON) -I -S -B tests/test_linux_substring_v1_replay.py \
	  --report "$(LINUX_SUBSTRING_NATIVE_OUTPUT)/report.json"
