# Real file-backed exec and dependency controls through qualified native IRET.
.PHONY: test-guest-file-exec-native-return
test-guest-file-exec-native-return: check-compiler build/boot-cases.bin
	@set -eu; out=$$(mktemp -d build/guest-file-exec-native-return.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_guest_file_exec_native_return.py \
	  --compiler "$(HEPTA_COMPILER)" --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --return-compiler-dir "$(HEPTA_USER_FRAME_COMPILER_DIR)" --qemu "$(QEMU)" --output "$$out/run"; \
	cp "$$out/run/report.json" build/guest-file-exec-native-return-report.json
