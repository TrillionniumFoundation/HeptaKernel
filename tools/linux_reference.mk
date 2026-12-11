# Independent upstream Linux reference only; no reference object joins the HIA kernel.
.PHONY: test-pinned-linux-open-order
LINUX_REFERENCE_ROOT ?=
LINUX_REFERENCE_BUILD ?=
LINUX_REFERENCE_QEMU_BINARY ?= $(QEMU)

test-pinned-linux-open-order: | build
	@test -n "$(LINUX_REFERENCE_ROOT)" && test -n "$(LINUX_REFERENCE_BUILD)"
	@set -eu; out=$$(mktemp -d build/pinned-linux-open-order.XXXXXX); \
	$(PYTHON) -I -S -B tests/test_pinned_linux_open_order.py \
	  --linux-root "$(LINUX_REFERENCE_ROOT)" --kernel-build "$(LINUX_REFERENCE_BUILD)" \
	  --qemu "$(QEMU)" --qemu-binary "$(LINUX_REFERENCE_QEMU_BINARY)" \
	  --output "$$out/campaign"; \
	cp "$$out/campaign/report.json" build/pinned-linux-open-order-report.json

# Separate locked tmpfs/memfd reference; ordinary file/exec qualification only.
LINUX_SHMEM_REFERENCE_BUILD ?=
LINUX_SHMEM_REFERENCE_KERNEL ?= $(LINUX_SHMEM_REFERENCE_BUILD)/arch/x86/boot/bzImage
LINUX_SHMEM_REFERENCE_OUTPUT ?= build/pinned-linux-shmem-exec

.PHONY: test-pinned-linux-shmem-exec
test-pinned-linux-shmem-exec: | build
	@test -n "$(LINUX_SHMEM_REFERENCE_BUILD)"
	$(PYTHON) -I -S -B tests/test_linux_shmem_exec_reference.py \
	  --kernel-build "$(LINUX_SHMEM_REFERENCE_BUILD)" \
	  --kernel "$(LINUX_SHMEM_REFERENCE_KERNEL)" \
	  --qemu "$(QEMU)" \
	  --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(LINUX_SHMEM_REFERENCE_OUTPUT)"
