# Native Linux signed-low32 entry over the existing four-call I/O subset.
NATIVE_LINUX_VFS_IO_BUILD_OUTPUT ?= build/native-linux-vfs-io-bundle
NATIVE_LINUX_VFS_IO_HOST_OUTPUT ?= build/native-linux-vfs-io-host

.PHONY: build-linux-vfs-io test-linux-vfs-io
build-linux-vfs-io: check-compiler | build
	$(PYTHON) -I -S -B tools/build_hia_linux_vfs_io.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_LINUX_VFS_IO_BUILD_OUTPUT)"

test-linux-vfs-io: check-compiler | build
	$(PYTHON) -I -S -B tests/test_hia_linux_vfs_io.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_LINUX_VFS_IO_HOST_OUTPUT)"
