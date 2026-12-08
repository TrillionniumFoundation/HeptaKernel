# Native shared-OFD F_GETFL and bounded O_APPEND F_SETFL.
NATIVE_VFS_STATUS_FLAGS_OUTPUT ?= build/native-vfs-status-flags-host

.PHONY: test-vfs-status-flags-syscalls
test-vfs-status-flags-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_status_flags_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$(NATIVE_VFS_STATUS_FLAGS_OUTPUT)"
