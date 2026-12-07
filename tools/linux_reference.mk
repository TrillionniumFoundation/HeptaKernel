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
