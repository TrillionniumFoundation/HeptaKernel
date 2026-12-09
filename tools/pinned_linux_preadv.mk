# Independent actual Linux reference only. No reference C joins the HIA target.
.PHONY: test-pinned-linux-preadv
PINNED_PREADV_REFERENCE_ARCHIVE ?= validation/linux-tcp-peer-20261207/network-build.tar.xz
PINNED_PREADV_NATIVE_ARCHIVE ?= validation/native-vfs-preadv-main-20261209/execution-artifacts.tar.xz
PINNED_PREADV_QEMU_BINARY ?= $(QEMU)
PINNED_PREADV_OUTPUT ?= build/pinned-linux-preadv

test-pinned-linux-preadv: | build
	@set -eu; out=$$(mktemp -d "$(PINNED_PREADV_OUTPUT).XXXXXX"); \
	$(PYTHON) -I -S -B tests/test_pinned_linux_preadv.py \
	  --reference-archive "$(PINNED_PREADV_REFERENCE_ARCHIVE)" \
	  --native-archive "$(PINNED_PREADV_NATIVE_ARCHIVE)" \
	  --qemu "$(QEMU)" --qemu-binary "$(PINNED_PREADV_QEMU_BINARY)" \
	  --output "$$out/campaign" --archive "$$out/originals.tar.xz"

