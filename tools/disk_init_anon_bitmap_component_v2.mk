# SPDX-License-Identifier: GPL-2.0-only
# Run from the repository root. Source/build outputs must be fresh and external.
PYTHON ?= python3
HIA_ANON_BITMAP_ROOT ?= $(abspath ../heptakernel-anon-bitmap-component-v2)
HIA_ANON_BITMAP_SOURCE ?= $(HIA_ANON_BITMAP_ROOT)/source
HIA_ANON_BITMAP_TOOLS ?= $(HIA_ANON_BITMAP_ROOT)/ordinary-tools
HIA_ANON_BITMAP_VM_TOOLS ?= $(HIA_ANON_BITMAP_ROOT)/kernel-vmviews-tools
HIA_ANON_BITMAP_BUILD ?= $(HIA_ANON_BITMAP_ROOT)/component
ANON_BITMAP_RUNNER := tests/test_disk_init_anon_coordinator_linux_bitmap_v2_native.py
.DEFAULT_GOAL := test-anon-bitmap-component
.PHONY: check-anon-bitmap-component-source restore-anon-bitmap-component-tools build-anon-bitmap-component test-anon-bitmap-component

# Source-only has no compiler, restoration, native-library or guest dependency.
check-anon-bitmap-component-source:
	$(PYTHON) -I -S -B $(ANON_BITMAP_RUNNER) --source-only --output "$(HIA_ANON_BITMAP_SOURCE)"

# Prerequisite edges preserve stage order under make -j and several public goals.
# Existing restored tool directories may be reused; all five compiler profiles
# are independently revalidated by every fresh component build.
$(HIA_ANON_BITMAP_TOOLS)/report.json: | check-anon-bitmap-component-source
	$(PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(HIA_ANON_BITMAP_TOOLS)"

$(HIA_ANON_BITMAP_VM_TOOLS)/restoration-report.json: | $(HIA_ANON_BITMAP_TOOLS)/report.json
	$(PYTHON) -I -S -B tools/restore_hia_kernel_vmviews_compilers.py --output "$(HIA_ANON_BITMAP_VM_TOOLS)"

restore-anon-bitmap-component-tools: $(HIA_ANON_BITMAP_VM_TOOLS)/restoration-report.json

build-anon-bitmap-component: restore-anon-bitmap-component-tools
	$(PYTHON) -I -S -B $(ANON_BITMAP_RUNNER) \
	  --core-compiler "$(HIA_ANON_BITMAP_TOOLS)/qualified-tools/core/native-compiler-rebuilt-2" \
	  --views-compiler-dir "$(HIA_ANON_BITMAP_TOOLS)/qualified-tools/views" \
	  --disjoint-compiler-dir "$(HIA_ANON_BITMAP_TOOLS)/qualified-tools/disjoint" \
	  --kernel-compiler-dir "$(HIA_ANON_BITMAP_VM_TOOLS)/kernel" \
	  --vm-views-compiler-dir "$(HIA_ANON_BITMAP_VM_TOOLS)/vmviews" \
	  --output "$(HIA_ANON_BITMAP_BUILD)"

test-anon-bitmap-component: build-anon-bitmap-component
