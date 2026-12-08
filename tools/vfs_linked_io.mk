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

NATIVE_VFS_LINKED_IO_GUEST_OUTPUT ?= build/native-vfs-linked-io-guest

.PHONY: test-guest-native-vfs-linked-io
test-guest-native-vfs-linked-io: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_vfs_linked_io_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(strip $(QEMU_BINARY)),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_VFS_LINKED_IO_GUEST_OUTPUT)"
