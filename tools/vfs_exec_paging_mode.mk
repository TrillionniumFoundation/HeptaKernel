# Actual paging-mode admission, canonical-state preservation and file-exec retry.
ifndef HEPTA_VFS_EXEC_PAGING_MODE_MK
HEPTA_VFS_EXEC_PAGING_MODE_MK := 1

.PHONY: test-guest-file-exec-paging-mode
test-guest-file-exec-paging-mode: check-compiler | build
	@set -eu; out=$$(mktemp -d build/file-exec-paging-mode.XXXXXX); \
	$(PYTHON) -B tests/test_guest_file_exec_paging_mode.py \
	  --compiler "$(HEPTA_COMPILER)" --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$$out/run"; \
	cp "$$out/run/report.json" build/file-exec-paging-mode-report.json

endif
