# Bounded bitmap operations calling actual HIA memset32/memset64 providers.
PYTHON ?= python3
HIA_PRIMITIVES_CORE_COMPILER ?= $(HEPTA_COMPILER)
HIA_PRIMITIVES_DISJOINT_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
LINUX_BITMAP_WORD_FILL_OUTPUT ?= $(abspath build/linux-bitmap-bulk-word-fill-v1)

.PHONY: test-linux-bitmap-bulk-word-fill-v1-native verify-linux-bitmap-bulk-word-fill-v1-native test-linux-bitmap-bulk-word-fill-v1-replay
test-linux-bitmap-bulk-word-fill-v1-native:
	$(if $(strip $(HIA_PRIMITIVES_CORE_COMPILER)),,$(error Set HIA_PRIMITIVES_CORE_COMPILER))
	$(if $(strip $(HIA_PRIMITIVES_DISJOINT_DIR)),,$(error Set HIA_PRIMITIVES_DISJOINT_DIR))
	$(PYTHON) -I -S -B tools/author_linux_bitmap_bulk_word_fill_v1.py --check
	$(PYTHON) -I -S -B tests/test_linux_bitmap_bulk_word_fill_v1_native.py --core-compiler "$(HIA_PRIMITIVES_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_PRIMITIVES_DISJOINT_DIR)" --output "$(LINUX_BITMAP_WORD_FILL_OUTPUT)"

verify-linux-bitmap-bulk-word-fill-v1-native:
	$(PYTHON) -I -S -B tests/test_linux_bitmap_bulk_word_fill_v1_native.py --verify-only "$(LINUX_BITMAP_WORD_FILL_OUTPUT)/report.json"

test-linux-bitmap-bulk-word-fill-v1-replay:
	$(PYTHON) -I -S -B tests/test_linux_bitmap_bulk_word_fill_v1_replay.py --report "$(LINUX_BITMAP_WORD_FILL_OUTPUT)/report.json"
