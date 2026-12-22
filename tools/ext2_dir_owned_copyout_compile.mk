# SPDX-License-Identifier: GPL-2.0-only
# Explicit User-view compilation candidate; guest qualification is separate.
EXT2_DIR_COPYOUT_PYTHON ?= python3
EXT2_DIR_COPYOUT_USER_VIEWS_COMPILER_DIR ?= .toolchain/user-views-compiler
EXT2_DIR_COPYOUT_COMPILE_OUTPUT ?= build/native-ext2-dir-owned-copyout-compile
EXT2_DIR_COPYOUT_MODEL_OUTPUT ?= build/native-ext2-dir-owned-copyout-model.json

.PHONY: check-ext2-dir-owned-copyout-source native-ext2-dir-owned-copyout-model
check-ext2-dir-owned-copyout-source:
	$(EXT2_DIR_COPYOUT_PYTHON) -I -S -B tools/author_ext2_dir_owned_copyout.py

native-ext2-dir-owned-copyout-model: check-ext2-dir-owned-copyout-source
	$(EXT2_DIR_COPYOUT_PYTHON) -I -S -B tests/ext2_dir_owned_copyout_reference.py --output "$(EXT2_DIR_COPYOUT_MODEL_OUTPUT)"

.PHONY: native-ext2-dir-owned-copyout-compile native-ext2-dir-owned-copyout-compile-verify
native-ext2-dir-owned-copyout-compile:
	$(EXT2_DIR_COPYOUT_PYTHON) -I -S -B tests/ext2_dir_owned_copyout_build_support.py --user-views-compiler-dir "$(EXT2_DIR_COPYOUT_USER_VIEWS_COMPILER_DIR)" --output "$(EXT2_DIR_COPYOUT_COMPILE_OUTPUT)"

native-ext2-dir-owned-copyout-compile-verify:
	$(EXT2_DIR_COPYOUT_PYTHON) -I -S -B tests/ext2_dir_owned_copyout_build_support.py --verify-report "$(EXT2_DIR_COPYOUT_COMPILE_OUTPUT)/report.json"
