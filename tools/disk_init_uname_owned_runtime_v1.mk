# SPDX-License-Identifier: GPL-2.0-only
HIA_UNAME_OWNED_PYTHON ?= /usr/bin/python3
HIA_UNAME_OWNED_SOURCE_ROOT ?= $(CURDIR)
HIA_UNAME_OWNED_RUNTIME_REPORT ?=
HIA_UNAME_OWNED_QEMU_RESTORATION ?=
HIA_UNAME_OWNED_OUTPUT ?= $(abspath ../heptakernel-uname-owned-runtime-v1)
HIA_UNAME_OWNED_REPLAY ?= $(abspath ../heptakernel-uname-owned-runtime-v1-replay)
HIA_UNAME_OWNED_PREPARATION ?= $(abspath ../heptakernel-uname-owned-runtime-v1-preparation)
QEMU ?= qemu-system-x86_64
QEMU_BINARY ?= $(QEMU)

.PHONY: prepare-disk-init-uname-owned-v1 test-disk-init-uname-owned-v1 replay-disk-init-uname-owned-v1

prepare-disk-init-uname-owned-v1:
	$(HIA_UNAME_OWNED_PYTHON) -I -S -B tests/test_disk_init_uname_owned_runtime_v1.py \
	  --source-root "$(HIA_UNAME_OWNED_SOURCE_ROOT)" --prepare-only \
	  --output "$(HIA_UNAME_OWNED_PREPARATION)"

test-disk-init-uname-owned-v1:
	@set -eu; \
	  test -n "$(HIA_UNAME_OWNED_RUNTIME_REPORT)" || { \
	    echo 'Set HIA_UNAME_OWNED_RUNTIME_REPORT to the complete linked 103-object uname composition.' >&2; exit 1; }; \
	  qemu=$$(command -v "$(QEMU)"); binary=$$(command -v "$(QEMU_BINARY)"); \
	  LC_ALL=C LANG=C $(HIA_UNAME_OWNED_PYTHON) -I -S -B tests/test_disk_init_uname_owned_runtime_v1.py \
	    --source-root "$(HIA_UNAME_OWNED_SOURCE_ROOT)" \
	    --runtime-report "$(HIA_UNAME_OWNED_RUNTIME_REPORT)" \
	    $(if $(strip $(HIA_UNAME_OWNED_QEMU_RESTORATION)),--qemu-restoration "$(HIA_UNAME_OWNED_QEMU_RESTORATION)",) \
	    --qemu "$$qemu" --qemu-binary "$$binary" --output "$(HIA_UNAME_OWNED_OUTPUT)"
	$(MAKE) --no-print-directory -f tools/disk_init_uname_owned_runtime_v1.mk replay-disk-init-uname-owned-v1

replay-disk-init-uname-owned-v1:
	$(HIA_UNAME_OWNED_PYTHON) -I -S -B tests/test_disk_init_uname_owned_runtime_v1.py \
	  --source-root "$(HIA_UNAME_OWNED_SOURCE_ROOT)" \
	  --replay "$(HIA_UNAME_OWNED_OUTPUT)/report.json" --output "$(HIA_UNAME_OWNED_REPLAY)"
