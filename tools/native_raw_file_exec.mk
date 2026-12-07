# Independent native raw capture + real file exec/reexec selected-frame contract.
NATIVE_RAW_FILE_EXEC_HOST_OUTPUT ?= build/native-raw-file-exec-host
NATIVE_RAW_FILE_EXEC_GUEST_OUTPUT ?= build/native-raw-file-exec-guest

.PHONY: test-vfs-exec-return-frame test-guest-native-raw-file-exec
test-vfs-exec-return-frame: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_vfs_exec_return_frame.py \
	  --compiler "$(HEPTA_COMPILER)" --output "$(NATIVE_RAW_FILE_EXEC_HOST_OUTPUT)"

test-guest-native-raw-file-exec: check-compiler | build
	$(PYTHON) -I -S -B tests/test_guest_native_raw_file_exec.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --capture-compiler-dir "$(HEPTA_SYSCALL_CAPTURE_COMPILER_DIR)" \
	  --qemu "$(QEMU)" $(if $(QEMU_BINARY),--qemu-binary "$(QEMU_BINARY)",) \
	  --output "$(NATIVE_RAW_FILE_EXEC_GUEST_OUTPUT)"
