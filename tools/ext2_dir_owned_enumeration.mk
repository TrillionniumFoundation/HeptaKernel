# Ordinary directory authority transactions; no usercopy/default adoption.
EXT2_DIR_ENUM_PYTHON ?= python3
EXT2_DIR_ENUM_CORE_COMPILER ?= build/hia-bootstrap/native-compiler-rebuilt-2
EXT2_DIR_ENUM_VIEWS_COMPILER_DIR ?= build/hia-link-views-bootstrap
EXT2_DIR_ENUM_DISJOINT_COMPILER_DIR ?= build/hia-link-disjoint-bootstrap
EXT2_DIR_ENUM_OUTPUT ?= build/native-ext2-dir-owned-enumeration
EXT2_DIR_ENUM_SAVED_OUTPUT ?= build/native-ext2-dir-owned-enumeration-saved

.PHONY: native-ext2-dir-owned-enumeration native-ext2-dir-owned-enumeration-verify
native-ext2-dir-owned-enumeration:
	$(EXT2_DIR_ENUM_PYTHON) -I -S -B tests/test_ext2_dir_owned_enumeration.py --core-compiler "$(EXT2_DIR_ENUM_CORE_COMPILER)" --views-compiler-dir "$(EXT2_DIR_ENUM_VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(EXT2_DIR_ENUM_DISJOINT_COMPILER_DIR)" --output "$(EXT2_DIR_ENUM_OUTPUT)"
native-ext2-dir-owned-enumeration-verify:
	$(EXT2_DIR_ENUM_PYTHON) -I -S -B tests/test_ext2_dir_owned_enumeration.py --verify-only "$(EXT2_DIR_ENUM_OUTPUT)/report.json" --output "$(EXT2_DIR_ENUM_SAVED_OUTPUT)"
