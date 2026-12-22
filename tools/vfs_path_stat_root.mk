# Additive resident-root stat/lstat component. Does not select a runtime image.
VFS_PATH_STAT_ROOT_BUILD_OUTPUT ?= build/vfs-path-stat-root-build
VFS_PATH_STAT_ROOT_TEST_OUTPUT ?= build/vfs-path-stat-root-host

.PHONY: test-vfs-path-stat-root-source build-native-vfs-path-stat-root test-native-vfs-path-stat-root
test-vfs-path-stat-root-source:
	$(PYTHON) -I -S -B tools/author_x86_vfs_path_stat_root.py --check
	$(PYTHON) -I -S -B tests/test_x86_vfs_path_stat_root.py

build-native-vfs-path-stat-root:
	$(PYTHON) -I -S -B tests/vfs_path_stat_root_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(VFS_PATH_STAT_ROOT_BUILD_OUTPUT)"

test-native-vfs-path-stat-root: test-vfs-path-stat-root-source build-native-vfs-path-stat-root
	$(PYTHON) -I -S -B tests/test_x86_vfs_path_stat_root.py \
	  --native-report "$(VFS_PATH_STAT_ROOT_BUILD_OUTPUT)/report.json" \
	  --output "$(VFS_PATH_STAT_ROOT_TEST_OUTPUT)"
