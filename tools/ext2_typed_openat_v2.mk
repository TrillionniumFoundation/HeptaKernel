# SPDX-License-Identifier: GPL-2.0-only
TYPED_OPENAT_V2_PYTHON ?= python3
TYPED_OPENAT_V2_CORE_COMPILER_DIR ?=
TYPED_OPENAT_V2_VIEWS_COMPILER_DIR ?=
TYPED_OPENAT_V2_DISJOINT_COMPILER_DIR ?=
TYPED_OPENAT_V2_NATIVE_OUTPUT ?=

.PHONY: check-ext2-typed-openat-v2-source check-ext2-typed-openat-v2-native

check-ext2-typed-openat-v2-source:
	"$(TYPED_OPENAT_V2_PYTHON)" -I -S -B tools/author_ext2_typed_openat_v2.py --check
	"$(TYPED_OPENAT_V2_PYTHON)" -I -S -B tests/test_ext2_typed_openat_v2.py -v

check-ext2-typed-openat-v2-native:
	@test -n "$(TYPED_OPENAT_V2_CORE_COMPILER_DIR)" && test -n "$(TYPED_OPENAT_V2_VIEWS_COMPILER_DIR)" && test -n "$(TYPED_OPENAT_V2_DISJOINT_COMPILER_DIR)" && test -n "$(TYPED_OPENAT_V2_NATIVE_OUTPUT)" || (echo "Set the three qualified compiler directories and a fresh output path" >&2; exit 2)
	"$(TYPED_OPENAT_V2_PYTHON)" -I -S -B tests/run_ext2_typed_openat_v2_native.py \
	  --core-compiler-dir "$(TYPED_OPENAT_V2_CORE_COMPILER_DIR)" \
	  --views-compiler-dir "$(TYPED_OPENAT_V2_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(TYPED_OPENAT_V2_DISJOINT_COMPILER_DIR)" \
	  --output "$(TYPED_OPENAT_V2_NATIVE_OUTPUT)"
