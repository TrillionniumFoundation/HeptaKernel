# SPDX-License-Identifier: GPL-2.0-only
# Pure dispatch split composed with the original directory enumeration providers.
DIRFD_STAT_STACK_V1_PYTHON ?= python3
DIRFD_STAT_STACK_V1_WORK ?= $(abspath ../heptakernel-dirfd-stat-stack-v1)
DIRFD_STAT_STACK_V1_TMPDIR ?= $(DIRFD_STAT_STACK_V1_WORK)/tmp
DIRFD_STAT_STACK_V1_CORE_COMPILER ?=
DIRFD_STAT_STACK_V1_VIEWS_COMPILER_DIR ?=
DIRFD_STAT_STACK_V1_DISJOINT_COMPILER_DIR ?=
DIRFD_STAT_STACK_V1_GRAPH_REPORT ?= $(DIRFD_STAT_STACK_V1_WORK)/graph/report.json
DIRFD_STAT_STACK_V1_NATIVE_REPORT ?= $(DIRFD_STAT_STACK_V1_WORK)/native/report.json

.PHONY: check-ext2-dir-fd-stat-stack-v1-source restore-ext2-dir-fd-stat-stack-v1-tools \
 build-ext2-dir-fd-stat-stack-v1-native test-ext2-dir-fd-stat-stack-v1 \
 verify-ext2-dir-fd-stat-stack-v1-saved
check-ext2-dir-fd-stat-stack-v1-source:
	@test -d "$(DIRFD_STAT_STACK_V1_TMPDIR)" || (umask 077 && mkdir -p "$(DIRFD_STAT_STACK_V1_TMPDIR)")
	TMPDIR="$(DIRFD_STAT_STACK_V1_TMPDIR)" $(DIRFD_STAT_STACK_V1_PYTHON) -I -S -B tests/test_author_ext2_dir_fd_stat_owner_stack_v1.py
	TMPDIR="$(DIRFD_STAT_STACK_V1_TMPDIR)" $(DIRFD_STAT_STACK_V1_PYTHON) -I -S -B tests/test_author_ext2_dir_fd_stat_enumeration_stack_v1.py
	TMPDIR="$(DIRFD_STAT_STACK_V1_TMPDIR)" $(DIRFD_STAT_STACK_V1_PYTHON) -I -S -B tests/test_ext2_dir_fd_stat_owner_stack_v1_enumeration.py --source-only --output "$(DIRFD_STAT_STACK_V1_WORK)/source"

restore-ext2-dir-fd-stat-stack-v1-tools:
	@test -d "$(DIRFD_STAT_STACK_V1_TMPDIR)" || (umask 077 && mkdir -p "$(DIRFD_STAT_STACK_V1_TMPDIR)")
	TMPDIR="$(DIRFD_STAT_STACK_V1_TMPDIR)" $(DIRFD_STAT_STACK_V1_PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(DIRFD_STAT_STACK_V1_WORK)/tools"

build-ext2-dir-fd-stat-stack-v1-native:
	@test -n "$(DIRFD_STAT_STACK_V1_CORE_COMPILER)" -a -n "$(DIRFD_STAT_STACK_V1_VIEWS_COMPILER_DIR)" -a -n "$(DIRFD_STAT_STACK_V1_DISJOINT_COMPILER_DIR)" || (echo "Set all three DIRFD_STAT_STACK_V1 qualified compiler paths" >&2; exit 2)
	@test -d "$(DIRFD_STAT_STACK_V1_TMPDIR)" || (umask 077 && mkdir -p "$(DIRFD_STAT_STACK_V1_TMPDIR)")
	TMPDIR="$(DIRFD_STAT_STACK_V1_TMPDIR)" $(DIRFD_STAT_STACK_V1_PYTHON) -I -S -B tests/ext2_dir_fd_stat_owner_stack_v1_enumeration_build_support.py --core-compiler "$(DIRFD_STAT_STACK_V1_CORE_COMPILER)" --views-compiler-dir "$(DIRFD_STAT_STACK_V1_VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(DIRFD_STAT_STACK_V1_DISJOINT_COMPILER_DIR)" --output "$(DIRFD_STAT_STACK_V1_WORK)/graph"

test-ext2-dir-fd-stat-stack-v1:
	@test -d "$(DIRFD_STAT_STACK_V1_TMPDIR)" || (umask 077 && mkdir -p "$(DIRFD_STAT_STACK_V1_TMPDIR)")
	TMPDIR="$(DIRFD_STAT_STACK_V1_TMPDIR)" $(DIRFD_STAT_STACK_V1_PYTHON) -I -S -B tests/test_ext2_dir_fd_stat_owner_stack_v1_enumeration.py --graph-report "$(DIRFD_STAT_STACK_V1_GRAPH_REPORT)" --output "$(DIRFD_STAT_STACK_V1_WORK)/native"

verify-ext2-dir-fd-stat-stack-v1-saved:
	@test -d "$(DIRFD_STAT_STACK_V1_TMPDIR)" || (umask 077 && mkdir -p "$(DIRFD_STAT_STACK_V1_TMPDIR)")
	TMPDIR="$(DIRFD_STAT_STACK_V1_TMPDIR)" $(DIRFD_STAT_STACK_V1_PYTHON) -I -S -B tests/test_ext2_dir_fd_stat_owner_stack_v1_enumeration.py --verify-only "$(DIRFD_STAT_STACK_V1_NATIVE_REPORT)" --output "$(DIRFD_STAT_STACK_V1_WORK)/saved"
