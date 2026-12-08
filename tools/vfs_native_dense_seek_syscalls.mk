# Native dense RAM-file SEEK_DATA/SEEK_HOLE with unchanged scalar compatibility.
NATIVE_VFS_DENSE_SEEK_HOST_OUTPUT ?= build/native-vfs-dense-seek-host
NATIVE_VFS_DENSE_SEEK_LINUX_SOURCE ?= validation/native-vfs-dense-seek-20261208/pinned-linux-read_write.c
NATIVE_VFS_DENSE_SEEK_REGULAR_ROOT ?=

.PHONY: test-vfs-dense-seek-syscalls
test-vfs-dense-seek-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_dense_seek_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --linux-source "$(NATIVE_VFS_DENSE_SEEK_LINUX_SOURCE)" \
	  $(if $(NATIVE_VFS_DENSE_SEEK_REGULAR_ROOT),--linux-regular-root "$(NATIVE_VFS_DENSE_SEEK_REGULAR_ROOT)",) \
	  --output "$(NATIVE_VFS_DENSE_SEEK_HOST_OUTPUT)"
