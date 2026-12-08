# Native read-only F_DUPFD_QUERY open-description identity.
NATIVE_VFS_DUPFD_QUERY_OUTPUT ?= build/native-vfs-dupfd-query-host

.PHONY: test-vfs-dupfd-query-syscalls
test-vfs-dupfd-query-syscalls: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_dupfd_query_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$(NATIVE_VFS_DUPFD_QUERY_OUTPUT)"
