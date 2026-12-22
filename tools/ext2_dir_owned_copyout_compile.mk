# SPDX-License-Identifier: GPL-2.0-only
# Explicit User-view compilation candidate; guest qualification is separate.
EXT2_DIR_COPYOUT_PYTHON ?= python3
EXT2_DIR_COPYOUT_USER_VIEWS_COMPILER_DIR ?= build/hia-user-views-bootstrap
EXT2_DIR_COPYOUT_COMPILE_OUTPUT ?= build/native-ext2-dir-owned-copyout-compile

.PHONY: native-ext2-dir-owned-copyout-compile native-ext2-dir-owned-copyout-compile-verify
native-ext2-dir-owned-copyout-compile:
	$(EXT2_DIR_COPYOUT_PYTHON) -I -S -B tests/ext2_dir_owned_copyout_build_support.py --user-views-compiler-dir "$(EXT2_DIR_COPYOUT_USER_VIEWS_COMPILER_DIR)" --output "$(EXT2_DIR_COPYOUT_COMPILE_OUTPUT)"

native-ext2-dir-owned-copyout-compile-verify:
	$(EXT2_DIR_COPYOUT_PYTHON) -I -S -B tests/ext2_dir_owned_copyout_build_support.py --verify-report "$(EXT2_DIR_COPYOUT_COMPILE_OUTPUT)/report.json"
