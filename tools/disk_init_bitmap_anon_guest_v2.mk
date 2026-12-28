# SPDX-License-Identifier: GPL-2.0-only
# Reuse qualified v1 objects, then execute the separate configuration-owned guest.
HIA_ANON_GUEST_ROOT ?= $(abspath ../heptakernel-bitmap-anon-guest-v2)
include tools/disk_init_bitmap_anon_guest_v1.mk
HIA_ANON_GUEST_V2_BUILD ?= $(HIA_ANON_GUEST_ROOT)/build-v2
HIA_ANON_GUEST_V2_EXECUTION ?= $(HIA_ANON_GUEST_ROOT)/execution-v2
HIA_ANON_GUEST_V2_REPLAY ?= $(HIA_ANON_GUEST_ROOT)/semantic-replay-v2.json
.DEFAULT_GOAL := test-bitmap-anon-guest-v2
.PHONY: check-bitmap-anon-guest-v2-source build-bitmap-anon-guest-v2 execute-bitmap-anon-guest-v2 replay-bitmap-anon-guest-v2 test-bitmap-anon-guest-v2

# The retained entry must not restore or compile before the new source gate.
check-bitmap-anon-guest-source: check-bitmap-anon-guest-v2-source

check-bitmap-anon-guest-v2-source:
	$(PYTHON) -I -S -B tests/test_disk_init_bitmap_anon_guest_v2.py --check-sources

build-bitmap-anon-guest-v2: check-bitmap-anon-guest-v2-source build-bitmap-anon-guest
	$(PYTHON) -I -S -B tests/test_disk_init_bitmap_anon_guest_v2.py \
	  --base-build "$(HIA_ANON_GUEST_BUILD)/report.json" --build "$(HIA_ANON_GUEST_V2_BUILD)"

execute-bitmap-anon-guest-v2: build-bitmap-anon-guest-v2
	@set -eu; \
	  qemu=$$(command -v "$(QEMU)"); \
	  image_sha=$$(sha256sum "$(HIA_ANON_GUEST_V2_BUILD)/image/guest32.elf" | cut -d ' ' -f 1); \
	  build_sha=$$(sha256sum "$(HIA_ANON_GUEST_V2_BUILD)/report.json" | cut -d ' ' -f 1); \
	  $(PYTHON) -I -S -B tools/run_disk_init_bitmap_anon_guest_v2.py \
	    --image "$(HIA_ANON_GUEST_V2_BUILD)/image/guest32.elf" --image-sha256 "$$image_sha" \
	    --build-report-sha256 "$$build_sha" --qemu "$$qemu" --output "$(HIA_ANON_GUEST_V2_EXECUTION)"

replay-bitmap-anon-guest-v2: execute-bitmap-anon-guest-v2
	$(PYTHON) -I -S -B tests/test_disk_init_bitmap_anon_lifecycle_replay_v2.py \
	  --build-report "$(HIA_ANON_GUEST_V2_BUILD)/report.json" \
	  --execution "$(HIA_ANON_GUEST_V2_EXECUTION)/report.json" --controls --output "$(HIA_ANON_GUEST_V2_REPLAY)"

test-bitmap-anon-guest-v2: replay-bitmap-anon-guest-v2
