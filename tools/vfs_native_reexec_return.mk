# Three actual file execs through the qualified full-register native return.
.PHONY: test-guest-file-reexec-native-return
test-guest-file-reexec-native-return: check-compiler build/boot-cases.bin
	@set -eu; out=$$(mktemp -d build/guest-file-reexec-native-return.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_file_reexec_native_return.py \
	  --compiler "$(HEPTA_COMPILER)" --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --return-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" --qemu "$(QEMU)" --output "$$out/run"; \
	cp "$$out/run/report.json" build/guest-file-reexec-native-return-report.json
