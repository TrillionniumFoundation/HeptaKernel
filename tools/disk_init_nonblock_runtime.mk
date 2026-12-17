# Explicit105 candidate. The default104 cache and all original targets stay independent.
DISK_INIT_NONBLOCK_RUNTIME_OUTPUT ?= build/disk-init-nonblock-runtime105
DISK_INIT_NONBLOCK_BINDING_TEST_OUTPUT ?= build/disk-init-nonblock-runtime105-binding
DISK_INIT_NONBLOCK_TRANSPORT_TEST_OUTPUT ?= build/disk-init-nonblock-runtime105-transport
DISK_INIT_NONBLOCK_GUEST_TEST_OUTPUT ?= build/disk-init-nonblock-runtime105-guest
DISK_INIT_NONBLOCK_REFERENCE_KERNEL_BUILD ?=
DISK_INIT_NONBLOCK_LINUX_REFERENCE_OUTPUT ?= build/linux-ofd-nonblock-reference105
DISK_INIT_NONBLOCK_LINUX_REFERENCE ?= $(DISK_INIT_NONBLOCK_LINUX_REFERENCE_OUTPUT)/report.json

.PHONY: disk-init-nonblock-runtime test-disk-init-nonblock-binding
.PHONY: test-disk-init-nonblock-transport test-disk-init-nonblock-runtime
.PHONY: test-disk-init-nonblock-qualification test-disk-init-nonblock-linux-reference

disk-init-nonblock-runtime:
	$(PYTHON) -B tools/ensure_disk_init_nonblock_runtime.py $(EXT2_VFS_BRIDGE_COMPILERS) --irq-compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" --user-views-compiler-dir "$(HEPTA_USER_VIEWS_COMPILER_DIR)" --anoncall-compiler-dir "$(HEPTA_ANONCALL_COMPILER_DIR)" --bootcall-compiler-dir "$(HEPTA_BOOTCALL_COMPILER_DIR)" \
	  --tls-snapshot-compiler "$(HEPTA_TLS_SNAPSHOT_COMPILER)" \
	  --kernel-tls-compiler-report "$(HEPTA_KERNEL_TLS_COMPILER_REPORT)" \
	  --tlscall-compiler-dir "$(HEPTA_TLSCALL_COMPILER_DIR)" \
	  --output "$(DISK_INIT_NONBLOCK_RUNTIME_OUTPUT)"

test-disk-init-nonblock-binding: disk-init-nonblock-runtime
	$(PYTHON) -I -S -B tests/test_disk_init_nonblock_runtime_binding.py \
	  --runtime-report "$(DISK_INIT_NONBLOCK_RUNTIME_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_NONBLOCK_BINDING_TEST_OUTPUT)"

test-disk-init-nonblock-transport: disk-init-nonblock-runtime
	$(PYTHON) -I -S -B tests/test_disk_init_nonblock_transport.py \
	  --runtime-report "$(DISK_INIT_NONBLOCK_RUNTIME_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_NONBLOCK_TRANSPORT_TEST_OUTPUT)"

test-disk-init-nonblock-runtime: disk-init-nonblock-runtime
	$(PYTHON) -I -S -B tests/test_disk_init_nonblock_runtime.py \
	  --runtime-report "$(DISK_INIT_NONBLOCK_RUNTIME_OUTPUT)/report.json" \
	  --linux-reference "$(DISK_INIT_NONBLOCK_LINUX_REFERENCE)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_NONBLOCK_GUEST_TEST_OUTPUT)"

# First publish the cache serially. The three read-only consumers may then run
# with bounded make concurrency; each has a disjoint output directory.
test-disk-init-nonblock-qualification: test-disk-init-nonblock-binding test-disk-init-nonblock-transport test-disk-init-nonblock-runtime

# This upstream reference is separate from all HIA objects and from the new
# PC/Q35 execution count. A locked kernel build must be supplied explicitly.
test-disk-init-nonblock-linux-reference:
	@test -n "$(DISK_INIT_NONBLOCK_REFERENCE_KERNEL_BUILD)"
	$(PYTHON) -B tests/linux_ofd_nonblock_reference.py \
	  --repository "$(CURDIR)" \
	  --kernel-build "$(DISK_INIT_NONBLOCK_REFERENCE_KERNEL_BUILD)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_NONBLOCK_LINUX_REFERENCE_OUTPUT)"
