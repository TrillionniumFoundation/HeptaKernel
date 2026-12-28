# SPDX-License-Identifier: GPL-2.0-only
VFS_PATH_STAT_STRING_CORE_COMPILER ?= $(HIA_PRIMITIVES_CORE_COMPILER)
VFS_PATH_STAT_STRING_DISJOINT_DIR ?= $(HIA_PRIMITIVES_DISJOINT_DIR)
VFS_PATH_STAT_STRING_VIEWS_DIR ?= $(HEPTA_LINK_VIEWS_COMPILER_DIR)
VFS_PATH_STAT_STRING_OUTPUT ?= $(abspath build/vfs-path-stat-root-string-v1)

.PHONY: test-vfs-path-stat-root-string-v1-native verify-vfs-path-stat-root-string-v1-native test-vfs-path-stat-root-string-v1-replay
test-vfs-path-stat-root-string-v1-native:
	$(if $(strip $(VFS_PATH_STAT_STRING_CORE_COMPILER)),,$(error Set VFS_PATH_STAT_STRING_CORE_COMPILER))
	$(if $(strip $(VFS_PATH_STAT_STRING_DISJOINT_DIR)),,$(error Set VFS_PATH_STAT_STRING_DISJOINT_DIR))
	$(if $(strip $(VFS_PATH_STAT_STRING_VIEWS_DIR)),,$(error Set VFS_PATH_STAT_STRING_VIEWS_DIR))
	$(PYTHON) -I -S -B tests/test_vfs_path_stat_root_string_v1.py \
	  --core-compiler "$(VFS_PATH_STAT_STRING_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(VFS_PATH_STAT_STRING_DISJOINT_DIR)" \
	  --views-compiler-dir "$(VFS_PATH_STAT_STRING_VIEWS_DIR)" \
	  --output "$(VFS_PATH_STAT_STRING_OUTPUT)"

verify-vfs-path-stat-root-string-v1-native:
	$(PYTHON) -I -S -B tests/test_vfs_path_stat_root_string_v1.py \
	  --verify-only "$(VFS_PATH_STAT_STRING_OUTPUT)/report.json"

test-vfs-path-stat-root-string-v1-replay:
	$(PYTHON) -I -S -B tests/test_vfs_path_stat_root_string_v1_replay.py \
	  --report "$(VFS_PATH_STAT_STRING_OUTPUT)/report.json"
