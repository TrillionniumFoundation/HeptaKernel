# SPDX-License-Identifier: GPL-2.0-only
# Typed ordinary regular read/pread dispatch; explicit qualified tools and fresh outputs.
REGFD_READ_V1_PYTHON ?= python3
REGFD_READ_V1_WORK ?= $(abspath ../heptakernel-regular-read-dispatch-v1)
REGFD_READ_V1_TMPDIR ?= $(REGFD_READ_V1_WORK)/tmp
REGFD_READ_V1_CORE_COMPILER ?=
REGFD_READ_V1_VIEWS_COMPILER_DIR ?=
REGFD_READ_V1_DISJOINT_COMPILER_DIR ?=
REGFD_READ_V1_SOURCE_OUTPUT ?= $(REGFD_READ_V1_WORK)/source
REGFD_READ_V1_GRAPH_OUTPUT ?= $(REGFD_READ_V1_WORK)/graph
REGFD_READ_V1_GRAPH_REPORT ?= $(REGFD_READ_V1_GRAPH_OUTPUT)/report.json
REGFD_READ_V1_NATIVE_OUTPUT ?= $(REGFD_READ_V1_WORK)/native
REGFD_READ_V1_NATIVE_REPORT ?= $(REGFD_READ_V1_NATIVE_OUTPUT)/report.json
REGFD_READ_V1_SAVED_OUTPUT ?= $(REGFD_READ_V1_WORK)/saved
REGFD_READ_V1_TOOLS_OUTPUT ?= $(REGFD_READ_V1_WORK)/restored-tools

.PHONY: check-ext2-regular-fd-read-dispatch-v1-source build-ext2-regular-fd-read-dispatch-v1-native \
 test-ext2-regular-fd-read-dispatch-v1 verify-ext2-regular-fd-read-dispatch-v1-saved \
 restore-ext2-regular-fd-read-dispatch-v1-tools
check-ext2-regular-fd-read-dispatch-v1-source:
	@test -d "$(REGFD_READ_V1_TMPDIR)" || (umask 077 && mkdir -p "$(REGFD_READ_V1_TMPDIR)")
	TMPDIR="$(REGFD_READ_V1_TMPDIR)" $(REGFD_READ_V1_PYTHON) -I -S -B tools/author_ext2_regular_fd_read_dispatch_v1.py --check
	TMPDIR="$(REGFD_READ_V1_TMPDIR)" $(REGFD_READ_V1_PYTHON) -I -S -B tests/test_author_ext2_regular_fd_read_dispatch_v1.py
	TMPDIR="$(REGFD_READ_V1_TMPDIR)" $(REGFD_READ_V1_PYTHON) -I -S -B tests/test_ext2_regular_fd_read_dispatch_v1_models.py
	TMPDIR="$(REGFD_READ_V1_TMPDIR)" $(REGFD_READ_V1_PYTHON) -I -S -B tests/test_ext2_regular_fd_read_dispatch_v1_enumeration.py --source-only --output "$(REGFD_READ_V1_SOURCE_OUTPUT)"

restore-ext2-regular-fd-read-dispatch-v1-tools:
	$(REGFD_READ_V1_PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(REGFD_READ_V1_TOOLS_OUTPUT)"

build-ext2-regular-fd-read-dispatch-v1-native:
	@test -n "$(REGFD_READ_V1_CORE_COMPILER)" -a -n "$(REGFD_READ_V1_VIEWS_COMPILER_DIR)" -a -n "$(REGFD_READ_V1_DISJOINT_COMPILER_DIR)" || (echo "Set all three REGFD_READ_V1 qualified compiler paths" >&2; exit 2)
	@test -d "$(REGFD_READ_V1_TMPDIR)" || (umask 077 && mkdir -p "$(REGFD_READ_V1_TMPDIR)")
	TMPDIR="$(REGFD_READ_V1_TMPDIR)" $(REGFD_READ_V1_PYTHON) -I -S -B tests/ext2_regular_fd_read_dispatch_v1_enumeration_build_support.py --core-compiler "$(REGFD_READ_V1_CORE_COMPILER)" --views-compiler-dir "$(REGFD_READ_V1_VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(REGFD_READ_V1_DISJOINT_COMPILER_DIR)" --output "$(REGFD_READ_V1_GRAPH_OUTPUT)"

test-ext2-regular-fd-read-dispatch-v1:
	@test -d "$(REGFD_READ_V1_TMPDIR)" || (umask 077 && mkdir -p "$(REGFD_READ_V1_TMPDIR)")
	TMPDIR="$(REGFD_READ_V1_TMPDIR)" $(REGFD_READ_V1_PYTHON) -I -S -B tests/test_ext2_regular_fd_read_dispatch_v1_enumeration.py --graph-report "$(REGFD_READ_V1_GRAPH_REPORT)" --output "$(REGFD_READ_V1_NATIVE_OUTPUT)"

verify-ext2-regular-fd-read-dispatch-v1-saved:
	@test -d "$(REGFD_READ_V1_TMPDIR)" || (umask 077 && mkdir -p "$(REGFD_READ_V1_TMPDIR)")
	TMPDIR="$(REGFD_READ_V1_TMPDIR)" $(REGFD_READ_V1_PYTHON) -I -S -B tests/test_ext2_regular_fd_read_dispatch_v1_enumeration.py --verify-only "$(REGFD_READ_V1_NATIVE_REPORT)" --output "$(REGFD_READ_V1_SAVED_OUTPUT)"
