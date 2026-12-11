# Native ext2 initialization and unchanged resident VFS owners.
NATIVE_EXT2_VFS_IMPORT_OUTPUT ?= build/native-ext2-vfs-import

.PHONY: test-native-ext2-vfs-import

test-native-ext2-vfs-import:
	$(PYTHON) -B tests/test_ext2_vfs_import.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_EXT2_VFS_IMPORT_OUTPUT)"
