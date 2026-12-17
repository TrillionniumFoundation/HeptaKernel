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

# Full original102-target qualification against an explicit105 cache.
# The caller must supply the same locked producer and Linux-reference inputs
# as the existing default-runtime CI. The default target remains unchanged.
DISK_INIT_NONBLOCK_DEFAULT_MATRIX_TARGETS := \
	test-native-disk-init-boot-observe \
	test-disk-init-boot-observe-binding \
	test-native-disk-init-paging-activate \
	test-disk-init-paging-activate-binding \
	test-native-disk-init-activation-start \
	test-disk-init-activation-start-binding \
	test-native-disk-init-stop-start \
	test-disk-init-stop-start-binding \
	test-native-disk-init-boot-progress \
	test-disk-init-boot-progress-binding \
	test-native-disk-init-storage-prepare \
	test-disk-init-storage-prepare-binding \
	test-native-disk-init-callback-finish \
	test-disk-init-callback-finish-binding \
	test-native-disk-init-callback-observe \
	test-disk-init-callback-observe-transport \
	test-disk-init-callback-observe-binding \
	test-native-disk-init-exit-publish \
	test-disk-init-exit-publish-transport \
	test-disk-init-exit-publish-binding \
	test-disk-init-syscall-exit-stack \
	test-native-disk-init-fault-publish \
	test-disk-init-fault-publish-transport \
	test-disk-init-fault-publish-binding \
	test-disk-init-fault-stack \
	test-disk-init-paging-start-binding \
	test-native-disk-init-paging-start \
	test-disk-init-anon-start-binding \
	test-native-disk-init-anon-start \
	test-disk-init-pages-start-binding \
	test-disk-init-context-start-binding \
	test-disk-init-stack-start-binding \
	test-disk-init-resource-layout \
	test-disk-init-arena-entry \
	test-disk-init-boot-stack \
	test-native-disk-init-exec-fetch \
	test-native-disk-init-exec-prepare \
	test-native-disk-init-exec-start \
	test-disk-init-exec-start-binding \
	test-disk-init-exec-fetch-runtime \
	test-native-disk-boot-memory \
	test-native-disk-init-user-paging \
	test-native-disk-init-descriptors \
	test-native-disk-init-elf-pages \
	test-native-disk-init-user-context \
	test-native-disk-init-elf-layout \
	test-native-disk-init-start-stack \
	test-native-vfs-fstat \
	test-native-vfs-frame-bridge \
	test-disk-init-runtime \
	test-disk-init-runtime-readonly \
	test-disk-init-process \
	test-disk-init-cr3-refusal \
	test-disk-init-stop-paths \
	test-disk-init-timer \
	test-native-disk-init-pmm \
	test-native-disk-init-memory-admit \
	test-disk-init-memory-admit-binding \
	test-native-disk-init-memory-start \
	test-disk-init-memory-start-binding \
	test-native-disk-init-user-memory-claim \
	test-disk-init-pmm-runtime \
	test-disk-init-loader-alias-retire-reference \
	test-disk-init-loader-alias-retire-refusal \
	test-native-disk-init-anon-model \
	test-native-disk-init-anon-ownership \
	test-native-disk-init-anon-coordinator \
	test-native-disk-init-anon-zero-readers \
	test-disk-init-anon-runtime \
	test-disk-init-mprotect-runtime \
	test-disk-init-mprotect-faults \
	test-native-disk-init-usercopy-plan \
	test-native-vfs-path-stat \
	test-native-vfs-newfstatat \
	test-disk-init-path-stat-runtime \
	test-disk-init-newfstatat-runtime \
	test-disk-init-usercopy-runtime \
	test-disk-init-owned-fstat-runtime \
	test-disk-init-owned-pio-runtime \
	test-disk-init-owned-stat-runtime \
	test-disk-init-owned-stat-metadata \
	test-disk-init-owned-path-caller \
	test-disk-init-owned-path-runtime \
	test-disk-init-owned-open-caller \
	test-disk-init-owned-open-runtime \
	test-disk-init-owned-iovec-caller \
	test-disk-init-owned-iovec-runtime \
	test-disk-init-owned-piov-caller \
	test-disk-init-owned-piov-runtime \
	test-disk-init-owned-piov2-caller \
	test-disk-init-owned-piov2-runtime \
	test-disk-init-owned-fionread-caller \
	test-disk-init-owned-fionread-runtime \
	test-disk-init-ioctl-cloexec-caller \
	test-disk-init-ioctl-cloexec-runtime \
	test-native-disk-init-tls-user-snapshot \
	test-disk-init-tls-frame-binding \
	test-disk-init-tls-set-runtime \
	test-native-disk-init-tls-get-copyout \
	test-disk-init-tls-get-binding \
	test-disk-init-tls-get-runtime

.PHONY: test-disk-init-nonblock-default-matrix
test-disk-init-nonblock-default-matrix:
	$(MAKE) --output-sync=target \
	  DISK_INIT_RUNTIME_ENSURER=tools/ensure_disk_init_nonblock_runtime.py \
	  DISK_INIT_RUNTIME_OUTPUT="$(DISK_INIT_NONBLOCK_RUNTIME_OUTPUT)" \
	  test-disk-init-runtime-cache
	$(MAKE) --keep-going --jobs=2 --output-sync=target \
	  DISK_INIT_RUNTIME_ENSURER=tools/ensure_disk_init_nonblock_runtime.py \
	  DISK_INIT_RUNTIME_OUTPUT="$(DISK_INIT_NONBLOCK_RUNTIME_OUTPUT)" \
	  $(DISK_INIT_NONBLOCK_DEFAULT_MATRIX_TARGETS)
