# Additive ordinary frame candidate, linked to real HIA providers.
VFS_FRAME_PATH_STAT_ROOT_BUILD_OUTPUT ?= build/vfs-frame-path-stat-root-build
VFS_FRAME_PATH_STAT_ROOT_TEST_OUTPUT ?= build/vfs-frame-path-stat-root-host
VFS_FRAME_PATH_STAT_ROOT_REPORT ?=

.PHONY: test-vfs-frame-path-stat-root-source build-native-vfs-frame-path-stat-root test-native-vfs-frame-path-stat-root verify-native-vfs-frame-path-stat-root
test-vfs-frame-path-stat-root-source:
	$(PYTHON) -I -S -B tools/author_vfs_frame_path_stat_root.py --check
	$(PYTHON) -I -S -B tests/test_vfs_frame_path_stat_root.py
	$(PYTHON) -I -S -B tests/test_vfs_frame_path_stat_root_replay.py

build-native-vfs-frame-path-stat-root:
	$(PYTHON) -I -S -B tests/vfs_frame_path_stat_root_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(VFS_FRAME_PATH_STAT_ROOT_BUILD_OUTPUT)"

test-native-vfs-frame-path-stat-root: test-vfs-frame-path-stat-root-source build-native-vfs-frame-path-stat-root
	$(PYTHON) -I -S -B tests/test_vfs_frame_path_stat_root.py \
	  --native-report "$(VFS_FRAME_PATH_STAT_ROOT_BUILD_OUTPUT)/report.json" \
	  --output "$(VFS_FRAME_PATH_STAT_ROOT_TEST_OUTPUT)"

verify-native-vfs-frame-path-stat-root:
	$(if $(strip $(VFS_FRAME_PATH_STAT_ROOT_REPORT)),,$(error Set VFS_FRAME_PATH_STAT_ROOT_REPORT to the completed host campaign report))
	$(PYTHON) -I -S -B tests/test_vfs_frame_path_stat_root.py \
	  --verify-only "$(VFS_FRAME_PATH_STAT_ROOT_REPORT)"
