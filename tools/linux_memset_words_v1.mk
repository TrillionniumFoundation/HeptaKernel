# Native HIA typed-word fills and exact pinned Linux comparisons.
PYTHON ?= python3
HIA_PRIMITIVES_CORE_COMPILER ?= $(HEPTA_COMPILER)
HIA_PRIMITIVES_DISJOINT_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
LINUX_MEMSET_WORDS_NATIVE_OUTPUT ?= $(abspath build/linux-memset-words-v1)

.PHONY: test-linux-memset-words-v1-native verify-linux-memset-words-v1-native test-linux-memset-words-v1-replay
test-linux-memset-words-v1-native:
	$(if $(strip $(HIA_PRIMITIVES_CORE_COMPILER)),,$(error Set HIA_PRIMITIVES_CORE_COMPILER))
	$(if $(strip $(HIA_PRIMITIVES_DISJOINT_DIR)),,$(error Set HIA_PRIMITIVES_DISJOINT_DIR))
	$(PYTHON) -I -S -B tools/author_linux_memset_words_v1.py --check
	$(PYTHON) -I -S -B tests/test_linux_memset_words_v1_native.py --core-compiler "$(HIA_PRIMITIVES_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_PRIMITIVES_DISJOINT_DIR)" --output "$(LINUX_MEMSET_WORDS_NATIVE_OUTPUT)"

verify-linux-memset-words-v1-native:
	$(PYTHON) -I -S -B tests/test_linux_memset_words_v1_native.py --verify-only "$(LINUX_MEMSET_WORDS_NATIVE_OUTPUT)/report.json"

test-linux-memset-words-v1-replay:
	$(PYTHON) -I -S -B tests/test_linux_memset_words_v1_replay.py --report "$(LINUX_MEMSET_WORDS_NATIVE_OUTPUT)/report.json"
