# The versioned native block contract adds device FLUSH and clean restart reads.
NATIVE_VIRTIO_BLK_FLUSH_OUTPUT ?= build/native-virtio-blk-flush

.PHONY: test-native-virtio-blk-flush

test-native-virtio-blk-flush:
	$(PYTHON) -B tests/test_x86_virtio_blk_flush.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_VIRTIO_BLK_FLUSH_OUTPUT)"
