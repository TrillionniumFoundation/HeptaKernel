# SPDX-License-Identifier: GPL-2.0-only
# Reproducible isolated guest. Run from the repository root with fresh outputs.
PYTHON ?= python3
QEMU ?= qemu-system-x86_64
HIA_ANON_GUEST_ROOT ?= $(abspath ../heptakernel-bitmap-anon-guest-v1)
HIA_ANON_GUEST_TOOLS ?= $(HIA_ANON_GUEST_ROOT)/ordinary-tools
HIA_ANON_GUEST_VM_TOOLS ?= $(HIA_ANON_GUEST_ROOT)/kernel-vmviews-tools
HIA_ANON_GUEST_BUILD ?= $(HIA_ANON_GUEST_ROOT)/build
HIA_ANON_GUEST_EXECUTION ?= $(HIA_ANON_GUEST_ROOT)/execution
HIA_ANON_GUEST_REPLAY ?= $(HIA_ANON_GUEST_ROOT)/semantic-replay.json
.DEFAULT_GOAL := test-bitmap-anon-guest
.PHONY: check-bitmap-anon-guest-source restore-bitmap-anon-guest-tools build-bitmap-anon-guest execute-bitmap-anon-guest replay-bitmap-anon-guest test-bitmap-anon-guest

check-bitmap-anon-guest-source:
	$(PYTHON) -I -S -B tests/test_disk_init_bitmap_anon_guest_v1.py --check-sources

$(HIA_ANON_GUEST_TOOLS)/report.json: | check-bitmap-anon-guest-source
	$(PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(HIA_ANON_GUEST_TOOLS)"

$(HIA_ANON_GUEST_VM_TOOLS)/restoration-report.json: | $(HIA_ANON_GUEST_TOOLS)/report.json
	$(PYTHON) -I -S -B tools/restore_hia_kernel_vmviews_compilers.py --output "$(HIA_ANON_GUEST_VM_TOOLS)"

restore-bitmap-anon-guest-tools: $(HIA_ANON_GUEST_VM_TOOLS)/restoration-report.json

build-bitmap-anon-guest: restore-bitmap-anon-guest-tools
	$(PYTHON) -I -S -B tests/test_disk_init_bitmap_anon_guest_v1.py \
	  --ordinary-tools "$(HIA_ANON_GUEST_TOOLS)/qualified-tools" \
	  --kernel-tools "$(HIA_ANON_GUEST_VM_TOOLS)" --build "$(HIA_ANON_GUEST_BUILD)"

execute-bitmap-anon-guest: build-bitmap-anon-guest
	@set -eu; \
	  qemu=$$(command -v "$(QEMU)"); \
	  image_sha=$$(sha256sum "$(HIA_ANON_GUEST_BUILD)/image/guest32.elf" | cut -d ' ' -f 1); \
	  build_sha=$$(sha256sum "$(HIA_ANON_GUEST_BUILD)/report.json" | cut -d ' ' -f 1); \
	  $(PYTHON) -I -S -B tools/run_disk_init_bitmap_anon_guest_v1.py \
	    --image "$(HIA_ANON_GUEST_BUILD)/image/guest32.elf" --image-sha256 "$$image_sha" \
	    --build-report-sha256 "$$build_sha" --qemu "$$qemu" --output "$(HIA_ANON_GUEST_EXECUTION)"

replay-bitmap-anon-guest: execute-bitmap-anon-guest
	$(PYTHON) -I -S -B tests/test_disk_init_bitmap_anon_lifecycle_replay_v1.py \
	  --build-report "$(HIA_ANON_GUEST_BUILD)/report.json" \
	  --execution "$(HIA_ANON_GUEST_EXECUTION)/report.json" --controls --output "$(HIA_ANON_GUEST_REPLAY)"

test-bitmap-anon-guest: replay-bitmap-anon-guest
