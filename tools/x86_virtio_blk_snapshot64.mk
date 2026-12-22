# Separate fixed-64-MiB snapshot build; original snapshot targets remain unchanged.
.PHONY: check-x86-virtio-blk-snapshot64 compile-x86-virtio-blk-snapshot64 verify-x86-virtio-blk-snapshot64
check-x86-virtio-blk-snapshot64:
	python3 -I -S -B tools/author_x86_virtio_blk_snapshot64.py --check
	python3 -I -S -B tests/test_x86_virtio_blk_snapshot64_source.py
compile-x86-virtio-blk-snapshot64:
	python3 -I -S -B tests/x86_virtio_blk_snapshot64_build_support.py --kernel-compiler-dir "$(KERNEL_COMPILER_DIR)" --output "$(SNAPSHOT64_OUTPUT)"
verify-x86-virtio-blk-snapshot64:
	python3 -I -S -B tests/x86_virtio_blk_snapshot64_build_support.py --verify-report "$(SNAPSHOT64_REPORT)"
