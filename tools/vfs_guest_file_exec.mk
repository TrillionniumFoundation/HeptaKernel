# File-backed execve uses the explicit kernel profile for publication and CR3.
.PHONY: test-vfs-exec-image-native test-guest-file-exec
test-vfs-exec-image-native: check-compiler | build
	$(PYTHON) -I -S -B tests/test_vfs_exec_image_native.py "$(HEPTA_COMPILER)" "$(HEPTA_KERNEL_COMPILER_DIR)"

test-guest-file-exec: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_file_exec.py "$(HEPTA_COMPILER)" "$(HEPTA_KERNEL_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_guest_file_exec.py "$(QEMU)"

# Kept explicit with the other kernel-profile targets: ordinary Core-only
# `make test` does not silently acquire a second compiler dependency.
