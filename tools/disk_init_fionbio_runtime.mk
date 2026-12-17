# Explicit106 FIONBIO candidate; each output belongs to this candidate only.
DISK_INIT_FIONBIO_RUNTIME_OUTPUT ?= build/disk-init-fionbio-runtime106
DISK_INIT_FIONBIO_STACK_TEST_OUTPUT ?= build/disk-init-fionbio-runtime106-stack
DISK_INIT_FIONBIO_TRANSPORT_TEST_OUTPUT ?= build/disk-init-fionbio-runtime106-transport
DISK_INIT_FIONBIO_GUEST_TEST_OUTPUT ?= build/disk-init-fionbio-runtime106-guest
DISK_INIT_FIONBIO_LINUX_REFERENCE ?= $(DISK_INIT_NONBLOCK_LINUX_REFERENCE)
DISK_INIT_FIONBIO_TEST_JOBS ?= 2

.PHONY: disk-init-fionbio-runtime test-disk-init-fionbio-stack
.PHONY: test-disk-init-fionbio-transport test-disk-init-fionbio-runtime
.PHONY: verify-disk-init-fionbio-runtime test-disk-init-fionbio-default-matrix
.PHONY: test-disk-init-fionbio-qualification

disk-init-fionbio-runtime:
	$(PYTHON) -B tools/ensure_disk_init_fionbio_runtime.py $(EXT2_VFS_BRIDGE_COMPILERS) \
	  --irq-compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" \
	  --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" \
	  --user-views-compiler-dir "$(HEPTA_USER_VIEWS_COMPILER_DIR)" \
	  --anoncall-compiler-dir "$(HEPTA_ANONCALL_COMPILER_DIR)" \
	  --bootcall-compiler-dir "$(HEPTA_BOOTCALL_COMPILER_DIR)" \
	  --tls-snapshot-compiler "$(HEPTA_TLS_SNAPSHOT_COMPILER)" \
	  --kernel-tls-compiler-report "$(HEPTA_KERNEL_TLS_COMPILER_REPORT)" \
	  --tlscall-compiler-dir "$(HEPTA_TLSCALL_COMPILER_DIR)" \
	  --output "$(DISK_INIT_FIONBIO_RUNTIME_OUTPUT)"

test-disk-init-fionbio-stack: disk-init-fionbio-runtime
	$(PYTHON) -I -S -B tools/check_disk_init_fionbio_syscall_exit_stack.py \
	  --runtime-report "$(DISK_INIT_FIONBIO_RUNTIME_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_FIONBIO_STACK_TEST_OUTPUT)"

# This executes the actual authored transport with four controlled callees.
# Native FIONBIO semantics and PC/Q35 execution remain separate gates.
test-disk-init-fionbio-transport:
	$(PYTHON) -I -S -B tests/test_disk_init_fionbio_transport.py \
	  --output "$(DISK_INIT_FIONBIO_TRANSPORT_TEST_OUTPUT)"

test-disk-init-fionbio-runtime: disk-init-fionbio-runtime
	@test -s "$(DISK_INIT_FIONBIO_LINUX_REFERENCE)"
	$(PYTHON) -I -S -B tests/test_disk_init_fionbio_runtime.py \
	  --runtime-report "$(DISK_INIT_FIONBIO_RUNTIME_OUTPUT)/report.json" \
	  --linux-reference "$(DISK_INIT_FIONBIO_LINUX_REFERENCE)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_FIONBIO_GUEST_TEST_OUTPUT)"

# Re-read the saved eight-case campaign. This target performs no new boots.
verify-disk-init-fionbio-runtime:
	$(PYTHON) -I -S -B tests/test_disk_init_fionbio_runtime.py \
	  --verify-only "$(DISK_INIT_FIONBIO_GUEST_TEST_OUTPUT)/report.json"

# Reuse the original101 Make targets plus their cache gate (102 total).
# Cache admission is serial; a cache failure stops the original matrix.
DISK_INIT_FIONBIO_DEFAULT_MATRIX_TARGETS = $(DISK_INIT_NONBLOCK_DEFAULT_MATRIX_TARGETS)

test-disk-init-fionbio-default-matrix:
	$(MAKE) --output-sync=target \
	  DISK_INIT_RUNTIME_ENSURER=tools/ensure_disk_init_fionbio_runtime.py \
	  DISK_INIT_RUNTIME_OUTPUT="$(DISK_INIT_FIONBIO_RUNTIME_OUTPUT)" \
	  test-disk-init-runtime-cache
	$(MAKE) --keep-going --jobs="$(DISK_INIT_FIONBIO_TEST_JOBS)" --output-sync=target \
	  DISK_INIT_RUNTIME_ENSURER=tools/ensure_disk_init_fionbio_runtime.py \
	  DISK_INIT_RUNTIME_OUTPUT="$(DISK_INIT_FIONBIO_RUNTIME_OUTPUT)" \
	  $(DISK_INIT_FIONBIO_DEFAULT_MATRIX_TARGETS)

# The complete predecessor matrix must finish before additional FIONBIO gates.
# Additional consumers have disjoint outputs and use one immutable candidate.
test-disk-init-fionbio-qualification:
	$(MAKE) test-disk-init-fionbio-default-matrix
	$(MAKE) --keep-going --jobs="$(DISK_INIT_FIONBIO_TEST_JOBS)" --output-sync=target \
	  test-disk-init-fionbio-stack test-disk-init-fionbio-transport test-disk-init-fionbio-runtime
	$(MAKE) verify-disk-init-fionbio-runtime
