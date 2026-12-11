# One exclusive access virtio-blk queue driven by the unchanged native kernel profile.
NATIVE_VIRTIO_BLK_ACCESS_OUTPUT ?= build/native-virtio-blk-access

.PHONY: test-native-virtio-blk-access

test-native-virtio-blk-access:
	$(PYTHON) -B tests/test_x86_virtio_blk_access.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_VIRTIO_BLK_ACCESS_OUTPUT)"
