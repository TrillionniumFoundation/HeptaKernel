# Native close_range over the canonical exclusive eight-descriptor VFS owner.
.PHONY: test-vfs-close-range
NATIVE_VFS_CLOSE_RANGE_OUTPUT ?= build/native-vfs-close-range

test-vfs-close-range: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_close_range_syscalls.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$(NATIVE_VFS_CLOSE_RANGE_OUTPUT)"
