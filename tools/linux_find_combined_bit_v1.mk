PYTHON ?= python3
HIA_PRIMITIVES_CORE_COMPILER ?= $(HEPTA_COMPILER)
HIA_PRIMITIVES_DISJOINT_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
LINUX_FIND_COMBINED_BIT_NATIVE_OUTPUT ?= /tmp/HeptaKernel-combined-bit-v1-native
LINUX_FIND_COMBINED_BIT_REPLAY_OUTPUT ?= /tmp/HeptaKernel-combined-bit-v1-replay

.PHONY: check-linux-find-combined-bit-v1-source test-linux-find-combined-bit-v1-native \
        verify-linux-find-combined-bit-v1-native test-linux-find-combined-bit-v1-replay \
        test-linux-find-combined-bit-v1-all

check-linux-find-combined-bit-v1-source:
	$(PYTHON) -I -S -B tools/author_linux_find_combined_bit_v1.py --check

test-linux-find-combined-bit-v1-native: check-linux-find-combined-bit-v1-source
	$(if $(strip $(HIA_PRIMITIVES_CORE_COMPILER)),,$(error Set HIA_PRIMITIVES_CORE_COMPILER))
	$(if $(strip $(HIA_PRIMITIVES_DISJOINT_DIR)),,$(error Set HIA_PRIMITIVES_DISJOINT_DIR))
	$(PYTHON) -I -S -B tests/test_linux_find_combined_bit_v1_native.py \
	  --core-compiler "$(HIA_PRIMITIVES_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(HIA_PRIMITIVES_DISJOINT_DIR)" \
	  --output "$(LINUX_FIND_COMBINED_BIT_NATIVE_OUTPUT)"

verify-linux-find-combined-bit-v1-native:
	$(PYTHON) -I -S -B tests/test_linux_find_combined_bit_v1_native.py \
	  --verify-only "$(LINUX_FIND_COMBINED_BIT_NATIVE_OUTPUT)/report.json"

test-linux-find-combined-bit-v1-replay:
	$(PYTHON) -I -S -B tests/test_linux_find_combined_bit_v1_replay.py \
	  --report "$(LINUX_FIND_COMBINED_BIT_NATIVE_OUTPUT)/report.json" \
	  --output "$(LINUX_FIND_COMBINED_BIT_REPLAY_OUTPUT)"

test-linux-find-combined-bit-v1-all: test-linux-find-combined-bit-v1-native
	$(PYTHON) -I -S -B tests/test_linux_find_combined_bit_v1_replay.py \
	  --report "$(LINUX_FIND_COMBINED_BIT_NATIVE_OUTPUT)/report.json" \
	  --output "$(LINUX_FIND_COMBINED_BIT_REPLAY_OUTPUT)"
