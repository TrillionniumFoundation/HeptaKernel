# SPDX-License-Identifier: GPL-2.0-only
# Complete typed FD graphs. Every campaign uses a fresh output directory.
TYPED_FD_V1_PYTHON ?= /usr/bin/python3
TYPED_FD_V1_FAMILY ?= flags
TYPED_FD_V1_WORK ?= $(abspath ../heptakernel-typed-fd-v1)
TYPED_FD_V1_TMPDIR ?= $(TYPED_FD_V1_WORK)/temporary
TYPED_FD_V1_TOOLS_OUTPUT ?= $(TYPED_FD_V1_WORK)/tools
TYPED_FD_V1_CORE_COMPILER ?= $(TYPED_FD_V1_TOOLS_OUTPUT)/qualified-tools/core/native-compiler-rebuilt-2
TYPED_FD_V1_VIEWS_COMPILER_DIR ?= $(TYPED_FD_V1_TOOLS_OUTPUT)/qualified-tools/views
TYPED_FD_V1_DISJOINT_COMPILER_DIR ?= $(TYPED_FD_V1_TOOLS_OUTPUT)/qualified-tools/disjoint
TYPED_FD_V1_FAMILY_OUTPUT ?= $(TYPED_FD_V1_WORK)/$(TYPED_FD_V1_FAMILY)
TYPED_FD_V1_GRAPH_OUTPUT ?= $(TYPED_FD_V1_FAMILY_OUTPUT)/graph
TYPED_FD_V1_GRAPH_REPORT ?= $(TYPED_FD_V1_GRAPH_OUTPUT)/report.json
TYPED_FD_V1_NATIVE_OUTPUT ?= $(TYPED_FD_V1_FAMILY_OUTPUT)/native
TYPED_FD_V1_NATIVE_REPORT ?= $(TYPED_FD_V1_NATIVE_OUTPUT)/report.json
TYPED_FD_V1_SAVED_OUTPUT ?= $(TYPED_FD_V1_FAMILY_OUTPUT)/saved
TYPED_FD_V1_CONTRACTS_OUTPUT ?= $(TYPED_FD_V1_FAMILY_OUTPUT)/contracts
TYPED_FD_V1_CONTRACTS_SAVED_OUTPUT ?= $(TYPED_FD_V1_FAMILY_OUTPUT)/contracts-saved

.PHONY: prepare-ext2-typed-fd-v1 check-ext2-typed-fd-v1-source \
 restore-ext2-typed-fd-v1-tools build-ext2-typed-fd-v1-native \
 test-ext2-typed-fd-v1 verify-ext2-typed-fd-v1-saved \
 test-ext2-typed-fd-v1-contracts verify-ext2-typed-fd-v1-contracts-saved

prepare-ext2-typed-fd-v1:
	@case "$(TYPED_FD_V1_FAMILY)" in flags|lifecycle) ;; *) echo 'TYPED_FD_V1_FAMILY must be flags or lifecycle' >&2; exit 2;; esac
	@test -d "$(TYPED_FD_V1_TMPDIR)" || (umask 077 && mkdir -p "$(TYPED_FD_V1_TMPDIR)")

check-ext2-typed-fd-v1-source: prepare-ext2-typed-fd-v1
	TMPDIR="$(TYPED_FD_V1_TMPDIR)" $(TYPED_FD_V1_PYTHON) -I -S -B tools/author_ext2_typed_fd_$(TYPED_FD_V1_FAMILY)_v1.py --check
	TMPDIR="$(TYPED_FD_V1_TMPDIR)" $(TYPED_FD_V1_PYTHON) -I -S -B tests/test_ext2_typed_fd_$(TYPED_FD_V1_FAMILY)_v1_model.py
	TMPDIR="$(TYPED_FD_V1_TMPDIR)" $(TYPED_FD_V1_PYTHON) -I -S -B tests/test_ext2_typed_fd_$(TYPED_FD_V1_FAMILY)_v1_runtime.py --output "$(TYPED_FD_V1_FAMILY_OUTPUT)/runtime-controls"
	@if test "$(TYPED_FD_V1_FAMILY)" = flags; then TMPDIR="$(TYPED_FD_V1_TMPDIR)" $(TYPED_FD_V1_PYTHON) -I -S -B tests/test_ext2_typed_fd_flags_v1_loader.py --output "$(TYPED_FD_V1_FAMILY_OUTPUT)/loader-controls"; fi

restore-ext2-typed-fd-v1-tools: prepare-ext2-typed-fd-v1
	TMPDIR="$(TYPED_FD_V1_TMPDIR)" $(TYPED_FD_V1_PYTHON) -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(TYPED_FD_V1_TOOLS_OUTPUT)"

build-ext2-typed-fd-v1-native: prepare-ext2-typed-fd-v1
	TMPDIR="$(TYPED_FD_V1_TMPDIR)" $(TYPED_FD_V1_PYTHON) -I -S -B tests/ext2_typed_fd_$(TYPED_FD_V1_FAMILY)_v1_build_support.py --core-compiler "$(TYPED_FD_V1_CORE_COMPILER)" --views-compiler-dir "$(TYPED_FD_V1_VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(TYPED_FD_V1_DISJOINT_COMPILER_DIR)" --output "$(TYPED_FD_V1_GRAPH_OUTPUT)"

test-ext2-typed-fd-v1: prepare-ext2-typed-fd-v1
	TMPDIR="$(TYPED_FD_V1_TMPDIR)" $(TYPED_FD_V1_PYTHON) -I -S -B tests/test_ext2_typed_fd_$(TYPED_FD_V1_FAMILY)_v1_native.py --graph-report "$(TYPED_FD_V1_GRAPH_REPORT)" --output "$(TYPED_FD_V1_NATIVE_OUTPUT)"

verify-ext2-typed-fd-v1-saved: prepare-ext2-typed-fd-v1
	TMPDIR="$(TYPED_FD_V1_TMPDIR)" $(TYPED_FD_V1_PYTHON) -I -S -B tests/test_ext2_typed_fd_$(TYPED_FD_V1_FAMILY)_v1_native.py --verify-only "$(TYPED_FD_V1_NATIVE_REPORT)" --output "$(TYPED_FD_V1_SAVED_OUTPUT)"

test-ext2-typed-fd-v1-contracts: prepare-ext2-typed-fd-v1
	@if test "$(TYPED_FD_V1_FAMILY)" = flags; then \
	 TMPDIR="$(TYPED_FD_V1_TMPDIR)" $(TYPED_FD_V1_PYTHON) -I -S -B tests/test_ext2_typed_fd_flags_v1_independent.py --graph-report "$(TYPED_FD_V1_GRAPH_REPORT)" --output "$(TYPED_FD_V1_CONTRACTS_OUTPUT)"; \
	 else TMPDIR="$(TYPED_FD_V1_TMPDIR)" $(TYPED_FD_V1_PYTHON) -I -S -B tests/test_ext2_typed_fd_lifecycle_v1_contracts.py --graph-report "$(TYPED_FD_V1_GRAPH_REPORT)" --output "$(TYPED_FD_V1_CONTRACTS_OUTPUT)"; fi

verify-ext2-typed-fd-v1-contracts-saved: prepare-ext2-typed-fd-v1
	@test "$(TYPED_FD_V1_FAMILY)" = flags || (echo 'Only the flags independent campaign provides this saved-reader target' >&2; exit 2)
	TMPDIR="$(TYPED_FD_V1_TMPDIR)" $(TYPED_FD_V1_PYTHON) -I -S -B tests/test_ext2_typed_fd_flags_v1_independent.py --verify-only "$(TYPED_FD_V1_CONTRACTS_OUTPUT)/report.json" --output "$(TYPED_FD_V1_CONTRACTS_SAVED_OUTPUT)"
