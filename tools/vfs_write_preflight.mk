# Read-only native write admission; no user-memory access or owner publication.
NATIVE_VFS_WRITE_PREFLIGHT_OUTPUT ?= build/native-vfs-write-preflight

.PHONY: test-vfs-write-preflight
test-vfs-write-preflight: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_write_preflight.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_VFS_WRITE_PREFLIGHT_OUTPUT)"
