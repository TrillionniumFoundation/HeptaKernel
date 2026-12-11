# One exclusive legacy virtio-blk queue driven by the unchanged native kernel profile.
NATIVE_VIRTIO_BLK_LEGACY_OUTPUT ?= build/native-virtio-blk-legacy

.PHONY: test-native-virtio-blk-legacy

test-native-virtio-blk-legacy:
	$(PYTHON) -B tests/test_x86_virtio_blk_legacy.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_VIRTIO_BLK_LEGACY_OUTPUT)"
