# Ordinary directory field scheduling; no privileged usercopy or default adoption.
EXT2_DIR_FIELD_PYTHON ?= python3
EXT2_DIR_FIELD_CORE_COMPILER ?= build/hia-bootstrap/native-compiler-rebuilt-2
EXT2_DIR_FIELD_VIEWS_COMPILER_DIR ?= build/hia-link-views-bootstrap
EXT2_DIR_FIELD_DISJOINT_COMPILER_DIR ?= build/hia-link-disjoint-bootstrap
EXT2_DIR_FIELD_OUTPUT ?= build/native-ext2-dir-owned-field-plan
EXT2_DIR_FIELD_SAVED_OUTPUT ?= build/native-ext2-dir-owned-field-plan-saved

.PHONY: native-ext2-dir-owned-field-plan native-ext2-dir-owned-field-plan-verify
native-ext2-dir-owned-field-plan:
	$(EXT2_DIR_FIELD_PYTHON) -I -S -B tests/test_ext2_dir_owned_field_plan.py --core-compiler "$(EXT2_DIR_FIELD_CORE_COMPILER)" --views-compiler-dir "$(EXT2_DIR_FIELD_VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(EXT2_DIR_FIELD_DISJOINT_COMPILER_DIR)" --output "$(EXT2_DIR_FIELD_OUTPUT)"
native-ext2-dir-owned-field-plan-verify:
	$(EXT2_DIR_FIELD_PYTHON) -I -S -B tests/test_ext2_dir_owned_field_plan.py --verify-only "$(EXT2_DIR_FIELD_OUTPUT)/report.json" --output "$(EXT2_DIR_FIELD_SAVED_OUTPUT)"
