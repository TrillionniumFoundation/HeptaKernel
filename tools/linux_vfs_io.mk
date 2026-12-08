# Native Linux signed-low32 entry over the existing four-call I/O subset.
NATIVE_LINUX_VFS_IO_BUILD_OUTPUT ?= build/native-linux-vfs-io-bundle
NATIVE_LINUX_VFS_IO_HOST_OUTPUT ?= build/native-linux-vfs-io-host
NATIVE_LINUX_VFS_IO_GUEST_OUTPUT ?= build/native-linux-vfs-io-guest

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

.PHONY: test-guest-native-linux-vfs-io
test-guest-native-linux-vfs-io: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_linux_vfs_io.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --link-views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_LINUX_VFS_IO_GUEST_OUTPUT)"
