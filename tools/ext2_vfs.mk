# Native ext2 initialization and unchanged resident VFS owners.
NATIVE_EXT2_VFS_IMPORT_OUTPUT ?= build/native-ext2-vfs-import

.PHONY: test-native-ext2-vfs-import

test-native-ext2-vfs-import:
	$(PYTHON) -B tests/test_ext2_vfs_import.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_EXT2_VFS_IMPORT_OUTPUT)"

NATIVE_EXT2_VFS_OUTPUT ?= build/native-ext2-vfs
.PHONY: test-native-ext2-vfs

test-native-ext2-vfs:
	$(PYTHON) -B tests/test_x86_ext2_vfs.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --subviews-compiler-dir "$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_EXT2_VFS_OUTPUT)"
