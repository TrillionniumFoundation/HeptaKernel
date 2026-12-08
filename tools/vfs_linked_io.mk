# Native cross-object routing of the bounded execution-pin I/O owners.
NATIVE_VFS_LINKED_IO_BUILD_OUTPUT ?= build/native-vfs-linked-io-bundle
NATIVE_VFS_LINKED_IO_HOST_OUTPUT ?= build/native-vfs-linked-io-host

.PHONY: build-vfs-linked-io test-vfs-linked-io
build-vfs-linked-io: check-compiler | build
	$(PYTHON) -I -S -B tools/build_hia_vfs_linked_io.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_VFS_LINKED_IO_BUILD_OUTPUT)"

test-vfs-linked-io: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_vfs_linked_io.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_VFS_LINKED_IO_HOST_OUTPUT)"
