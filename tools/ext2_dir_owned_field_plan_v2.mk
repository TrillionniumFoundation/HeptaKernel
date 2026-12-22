# Additive ordinary cross-batch field planning; no usercopy or default adoption.
EXT2_DIR_FIELD_V2_PYTHON ?= python3
EXT2_DIR_FIELD_V2_CORE_COMPILER ?= build/hia-bootstrap/native-compiler-rebuilt-2
EXT2_DIR_FIELD_V2_VIEWS_COMPILER_DIR ?= build/hia-link-views-bootstrap
EXT2_DIR_FIELD_V2_DISJOINT_COMPILER_DIR ?= build/hia-link-disjoint-bootstrap
EXT2_DIR_FIELD_V2_OUTPUT ?= build/native-ext2-dir-owned-field-plan-v2
EXT2_DIR_FIELD_V2_SAVED_OUTPUT ?= build/native-ext2-dir-owned-field-plan-v2-saved

.PHONY: native-ext2-dir-owned-field-plan-v2 native-ext2-dir-owned-field-plan-v2-verify
native-ext2-dir-owned-field-plan-v2:
	$(EXT2_DIR_FIELD_V2_PYTHON) -I -S -B tests/test_ext2_dir_owned_field_plan_v2.py --core-compiler "$(EXT2_DIR_FIELD_V2_CORE_COMPILER)" --views-compiler-dir "$(EXT2_DIR_FIELD_V2_VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(EXT2_DIR_FIELD_V2_DISJOINT_COMPILER_DIR)" --output "$(EXT2_DIR_FIELD_V2_OUTPUT)"
native-ext2-dir-owned-field-plan-v2-verify:
	$(EXT2_DIR_FIELD_V2_PYTHON) -I -S -B tests/test_ext2_dir_owned_field_plan_v2.py --verify-only "$(EXT2_DIR_FIELD_V2_OUTPUT)/report.json" --output "$(EXT2_DIR_FIELD_V2_SAVED_OUTPUT)"
