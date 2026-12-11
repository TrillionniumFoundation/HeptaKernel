NATIVE_EXT2_EXEC_OUTPUT ?= build/native-ext2-exec
.PHONY: test-native-ext2-exec
test-native-ext2-exec:
	$(PYTHON) -B tests/test_x86_ext2_exec.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_EXT2_EXEC_OUTPUT)"
