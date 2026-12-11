# Complete ext2 regular-file pointer trees; reference code is a host oracle.
NATIVE_EXT2_INDIRECT_OUTPUT ?= build/native-ext2-indirect
NATIVE_EXT2_INDIRECT_VIRTIO_OUTPUT ?= build/native-ext2-indirect-virtio

.PHONY: test-native-ext2-indirect test-native-ext2-indirect-virtio

test-native-ext2-indirect:
	$(PYTHON) -B tests/test_ext2_indirect.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(NATIVE_EXT2_INDIRECT_OUTPUT)"

test-native-ext2-indirect-virtio:
	$(PYTHON) -B tests/test_x86_ext2_indirect.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_EXT2_INDIRECT_VIRTIO_OUTPUT)"
