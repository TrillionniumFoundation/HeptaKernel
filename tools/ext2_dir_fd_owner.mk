# Resident typed directory FD owner; not default syscall adoption.
EXT2_DIR_FD_PYTHON ?= python3
EXT2_DIR_FD_CORE_COMPILER ?= build/hia-bootstrap/native-compiler-rebuilt-2
EXT2_DIR_FD_VIEWS_COMPILER_DIR ?= build/hia-link-views-bootstrap
EXT2_DIR_FD_DISJOINT_COMPILER_DIR ?= build/hia-link-disjoint-bootstrap
EXT2_DIR_FD_OUTPUT ?= build/native-ext2-dir-fd-owner
EXT2_DIR_FD_SAVED_OUTPUT ?= build/native-ext2-dir-fd-owner-saved

.PHONY: native-ext2-dir-fd-owner native-ext2-dir-fd-owner-verify
native-ext2-dir-fd-owner:
	$(EXT2_DIR_FD_PYTHON) -I -S -B tests/test_ext2_dir_fd_owner.py --core-compiler "$(EXT2_DIR_FD_CORE_COMPILER)" --views-compiler-dir "$(EXT2_DIR_FD_VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(EXT2_DIR_FD_DISJOINT_COMPILER_DIR)" --output "$(EXT2_DIR_FD_OUTPUT)"
native-ext2-dir-fd-owner-verify:
	$(EXT2_DIR_FD_PYTHON) -I -S -B tests/test_ext2_dir_fd_owner.py --verify-only "$(EXT2_DIR_FD_OUTPUT)/report.json" --output "$(EXT2_DIR_FD_SAVED_OUTPUT)"
