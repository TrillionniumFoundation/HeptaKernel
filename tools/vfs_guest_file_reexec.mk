# Three successful file-backed publications, cross-inode pins and bank reuse.
.PHONY: test-guest-file-reexec
test-guest-file-reexec: check-compiler build/boot-cases.bin
	$(PYTHON) -I -S -B tests/build_guest_file_reexec.py "$(HEPTA_COMPILER)" "$(HEPTA_KERNEL_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_guest_file_reexec.py "$(QEMU)"
