# Read-only native positional admission before faultable user transfer.
NATIVE_VFS_PIO_PREFLIGHT_OUTPUT ?= build/native-vfs-pio-preflight
.PHONY: test-vfs-pio-preflight
test-vfs-pio-preflight: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_pio_preflight.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_VFS_PIO_PREFLIGHT_OUTPUT)"
