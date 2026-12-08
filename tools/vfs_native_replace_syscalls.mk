# Original-owner-bound single-call dup2/dup3 and persistent real Linux oracle.
NATIVE_VFS_REPLACE_HOST_OUTPUT ?= build/native-vfs-replace-host
NATIVE_VFS_REPLACE_LINUX_SOURCE ?= validation/native-vfs-replace-syscalls-20261208/pinned-linux-file.c

.PHONY: test-vfs-replace-syscalls
test-vfs-replace-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_replace_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --linux-source "$(NATIVE_VFS_REPLACE_LINUX_SOURCE)" \
	  --output "$(NATIVE_VFS_REPLACE_HOST_OUTPUT)"
