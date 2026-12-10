# Native regular-file ioctl FIONREAD, bounded to the canonical RAM-file graph.
NATIVE_VFS_FIONREAD_OUTPUT ?= build/native-vfs-fionread-host

.PHONY: test-vfs-fionread-syscalls
test-vfs-fionread-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_fionread_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$(NATIVE_VFS_FIONREAD_OUTPUT)"
