# Native argv/envp admission, complete initial-stack bytes and real file exec.
.PHONY: test-vfs-exec-vectors-native test-guest-file-exec-vectors
test-vfs-exec-vectors-native: check-compiler | build
	$(PYTHON) -I -S -B tests/test_vfs_exec_vectors_native.py "$(HEPTA_COMPILER)" "$(HEPTA_KERNEL_COMPILER_DIR)"

test-guest-file-exec-vectors: check-compiler build/boot-cases.bin
	@set -eu; out=$$(mktemp -d build/guest-file-exec-vectors.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_file_exec_native_return.py \
	  --compiler "$(HEPTA_COMPILER)" --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --return-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" --qemu "$(QEMU)" --output "$$out/run" --vectors; \
	cp "$$out/run/report.json" build/guest-file-exec-vectors-report.json
