# SPDX-License-Identifier: GPL-2.0-only
EXT2_OPENAT_STRING_CORE_COMPILER ?= $(HIA_PRIMITIVES_CORE_COMPILER)
EXT2_OPENAT_STRING_VIEWS_DIR ?= $(HEPTA_LINK_VIEWS_COMPILER_DIR)
EXT2_OPENAT_STRING_DISJOINT_DIR ?= $(HIA_PRIMITIVES_DISJOINT_DIR)
EXT2_OPENAT_STRING_OUTPUT ?= $(abspath build/ext2-typed-openat-string-v1)

.PHONY: check-ext2-typed-openat-string-v1 test-ext2-typed-openat-string-v1-native verify-ext2-typed-openat-string-v1 test-ext2-typed-openat-string-v1-replay
check-ext2-typed-openat-string-v1:
	$(PYTHON) -I -S -B tools/author_ext2_typed_openat_string_v1.py --check

test-ext2-typed-openat-string-v1-native:
	$(if $(strip $(EXT2_OPENAT_STRING_CORE_COMPILER)),,$(error Set EXT2_OPENAT_STRING_CORE_COMPILER))
	$(if $(strip $(EXT2_OPENAT_STRING_VIEWS_DIR)),,$(error Set EXT2_OPENAT_STRING_VIEWS_DIR))
	$(if $(strip $(EXT2_OPENAT_STRING_DISJOINT_DIR)),,$(error Set EXT2_OPENAT_STRING_DISJOINT_DIR))
	$(PYTHON) -I -S -B tests/run_ext2_typed_openat_string_v1_native.py \
	  --core-compiler "$(EXT2_OPENAT_STRING_CORE_COMPILER)" \
	  --views-compiler-dir "$(EXT2_OPENAT_STRING_VIEWS_DIR)" \
	  --disjoint-compiler-dir "$(EXT2_OPENAT_STRING_DISJOINT_DIR)" \
	  --output "$(EXT2_OPENAT_STRING_OUTPUT)"

verify-ext2-typed-openat-string-v1:
	$(PYTHON) -I -S -B tests/run_ext2_typed_openat_string_v1_native.py --verify-only "$(EXT2_OPENAT_STRING_OUTPUT)/report.json"

test-ext2-typed-openat-string-v1-replay:
	$(PYTHON) -I -S -B tests/test_ext2_typed_openat_string_v1_replay.py --report "$(EXT2_OPENAT_STRING_OUTPUT)/report.json"
