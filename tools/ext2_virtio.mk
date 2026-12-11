# The block snapshot and ext2 parser use their existing, separately locked compilers.
NATIVE_EXT2_VIRTIO_OUTPUT ?= build/native-ext2-virtio
.PHONY: test-native-ext2-virtio
test-native-ext2-virtio:
	$(PYTHON) -B tests/test_x86_ext2_readonly.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_EXT2_VIRTIO_OUTPUT)"
