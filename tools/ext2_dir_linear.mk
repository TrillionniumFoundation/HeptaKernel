# Resident ext2 image to directory payload and three-function host composition.
EXT2_LINEAR_PYTHON ?= python3
EXT2_LINEAR_CORE_COMPILER ?= build/hia-bootstrap/native-compiler-rebuilt-2
EXT2_LINEAR_VIEWS_COMPILER_DIR ?= build/hia-link-views-bootstrap
EXT2_LINEAR_OUTPUT ?= build/native-ext2-dir-linear
EXT2_LINEAR_SAVED_OUTPUT ?= build/native-ext2-dir-linear-saved

.PHONY: native-ext2-dir-linear native-ext2-dir-linear-verify
native-ext2-dir-linear:
	$(EXT2_LINEAR_PYTHON) -I -S -B tests/test_ext2_dir_linear.py --core-compiler "$(EXT2_LINEAR_CORE_COMPILER)" --views-compiler-dir "$(EXT2_LINEAR_VIEWS_COMPILER_DIR)" --output "$(EXT2_LINEAR_OUTPUT)"
native-ext2-dir-linear-verify:
	$(EXT2_LINEAR_PYTHON) -I -S -B tests/test_ext2_dir_linear.py --verify-only "$(EXT2_LINEAR_OUTPUT)/report.json" --output "$(EXT2_LINEAR_SAVED_OUTPUT)"
