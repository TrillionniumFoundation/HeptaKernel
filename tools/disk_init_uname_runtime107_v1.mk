# SPDX-License-Identifier: GPL-2.0-only
# Standalone opt-in entry: make -f tools/disk_init_uname_runtime107_v1.mk TARGET
# Component qualification and final composition use disjoint fresh directories.
# Building a runtime reuses the explicitly supplied component reports.
UNAME107_PYTHON ?= /usr/bin/python3
UNAME107_BASELINE_REPORT ?=
UNAME107_USER_VIEWS_COMPILER_DIR ?=
UNAME107_DISJOINT_COMPILER_DIR ?=
UNAME107_CORE_COMPILER ?=
UNAME107_COMPONENT_OUTPUT ?= $(abspath ../heptakernel-uname-runtime107-components)
UNAME107_CANDIDATE_REPORT ?= $(UNAME107_COMPONENT_OUTPUT)/caller/report.json
UNAME107_OWNER_REPORT ?= $(UNAME107_COMPONENT_OUTPUT)/owner/report.json
UNAME107_OUTPUT ?= $(abspath ../heptakernel-uname-runtime107)
UNAME107_QEMU ?=
UNAME107_QEMU_BINARY ?=
UNAME107_QEMU_RESTORATION ?=
UNAME107_GUEST_OUTPUT ?= $(abspath ../heptakernel-uname-runtime107-guests)
UNAME107_AGGREGATE_OUTPUT ?= $(abspath ../heptakernel-uname-runtime107-aggregate)

.PHONY: check-uname-runtime107-source compile-uname-runtime107-caller
.PHONY: qualify-uname-runtime107-owner qualify-uname-runtime107-components
.PHONY: test-uname-runtime107-bindings build-uname-runtime107 verify-uname-runtime107
.PHONY: require-uname-runtime107-caller-compiler require-uname-runtime107-owner-compilers
.PHONY: require-uname-runtime107-input-reports require-uname-runtime107-owner-report
.PHONY: require-uname-runtime107-build-report

check-uname-runtime107-source:
	"$(UNAME107_PYTHON)" -I -S -B tools/author_disk_init_uname_runtime107_v1.py --check

require-uname-runtime107-caller-compiler:
	@test -n "$(UNAME107_USER_VIEWS_COMPILER_DIR)" && test -x "$(UNAME107_USER_VIEWS_COMPILER_DIR)/compiler-rebuilt-2" || { echo 'Set UNAME107_USER_VIEWS_COMPILER_DIR to the qualified compiler directory.' >&2; exit 2; }

require-uname-runtime107-owner-compilers:
	@test -n "$(UNAME107_DISJOINT_COMPILER_DIR)" && test -x "$(UNAME107_DISJOINT_COMPILER_DIR)/compiler-rebuilt-2" || { echo 'Set UNAME107_DISJOINT_COMPILER_DIR to the qualified compiler directory.' >&2; exit 2; }
	@test -n "$(UNAME107_CORE_COMPILER)" && test -x "$(UNAME107_CORE_COMPILER)" || { echo 'Set UNAME107_CORE_COMPILER to the pinned executable.' >&2; exit 2; }

compile-uname-runtime107-caller: require-uname-runtime107-caller-compiler check-uname-runtime107-source
	"$(UNAME107_PYTHON)" -I -S -B tests/disk_init_uname_frame_v1_build.py \
	  --user-views-compiler-dir "$(UNAME107_USER_VIEWS_COMPILER_DIR)" \
	  --output "$(UNAME107_COMPONENT_OUTPUT)/caller"

qualify-uname-runtime107-owner: require-uname-runtime107-owner-compilers
	"$(UNAME107_PYTHON)" -I -S -B tests/test_uname64_initial_v1_native.py \
	  --core-compiler "$(UNAME107_CORE_COMPILER)" \
	  --disjoint-compiler-directory "$(UNAME107_DISJOINT_COMPILER_DIR)" \
	  --output "$(UNAME107_COMPONENT_OUTPUT)/owner"

qualify-uname-runtime107-components: compile-uname-runtime107-caller qualify-uname-runtime107-owner

require-uname-runtime107-owner-report:
	@test -r "$(UNAME107_OWNER_REPORT)" || { echo 'Set UNAME107_OWNER_REPORT to a completed native UTS report.' >&2; exit 2; }

test-uname-runtime107-bindings: require-uname-runtime107-owner-report
	"$(UNAME107_PYTHON)" -I -S -B tests/test_disk_init_uname_runtime107_v1.py \
	  --owner-report "$(UNAME107_OWNER_REPORT)" -v

require-uname-runtime107-input-reports: require-uname-runtime107-owner-report
	@test -n "$(UNAME107_BASELINE_REPORT)" && test -r "$(UNAME107_BASELINE_REPORT)" || { echo 'Set UNAME107_BASELINE_REPORT to a verified runtime105 report.' >&2; exit 2; }
	@test -r "$(UNAME107_CANDIDATE_REPORT)" || { echo 'Set UNAME107_CANDIDATE_REPORT to the double-compiled uname caller report.' >&2; exit 2; }

build-uname-runtime107: require-uname-runtime107-input-reports check-uname-runtime107-source
	"$(UNAME107_PYTHON)" -I -S -B tools/build_disk_init_uname_runtime107_v1.py \
	  --baseline-report "$(UNAME107_BASELINE_REPORT)" \
	  --candidate-report "$(UNAME107_CANDIDATE_REPORT)" \
	  --owner-report "$(UNAME107_OWNER_REPORT)" --output "$(UNAME107_OUTPUT)"

require-uname-runtime107-build-report:
	@test -r "$(UNAME107_OUTPUT)/report.json" || { echo 'UNAME107_OUTPUT must contain the completed runtime107 report.' >&2; exit 2; }

verify-uname-runtime107: require-uname-runtime107-build-report
	"$(UNAME107_PYTHON)" -I -S -B tools/build_disk_init_uname_runtime107_v1.py \
	  --verify-only "$(UNAME107_OUTPUT)/report.json"

.PHONY: check-uname-runtime107-guest-sources qualify-uname-runtime107 aggregate-uname-runtime107
.PHONY: require-uname-runtime107-qemu require-uname-runtime107-execution

check-uname-runtime107-guest-sources:
	"$(UNAME107_PYTHON)" -I -S -B tools/run_disk_init_uname_runtime107_v1.py --check-sources

require-uname-runtime107-qemu:
	@test -n "$(UNAME107_QEMU)" && test -x "$(UNAME107_QEMU)" || { echo 'Set UNAME107_QEMU to the pinned QEMU launcher.' >&2; exit 2; }
	@test -n "$(UNAME107_QEMU_BINARY)" && test -x "$(UNAME107_QEMU_BINARY)" || { echo 'Set UNAME107_QEMU_BINARY to the pinned QEMU executable.' >&2; exit 2; }

qualify-uname-runtime107: require-uname-runtime107-build-report require-uname-runtime107-qemu check-uname-runtime107-guest-sources
	"$(UNAME107_PYTHON)" -I -S -B tools/run_disk_init_uname_runtime107_v1.py \
	  --build-report "$(UNAME107_OUTPUT)/report.json" \
	  --qemu "$(UNAME107_QEMU)" --qemu-binary "$(UNAME107_QEMU_BINARY)" \
	  $(if $(UNAME107_QEMU_RESTORATION),--qemu-restoration "$(UNAME107_QEMU_RESTORATION)") \
	  --output "$(UNAME107_GUEST_OUTPUT)"

require-uname-runtime107-execution:
	@test -r "$(UNAME107_GUEST_OUTPUT)/report.json" || { echo 'UNAME107_GUEST_OUTPUT must contain the complete 30-case execution report.' >&2; exit 2; }

aggregate-uname-runtime107: require-uname-runtime107-build-report require-uname-runtime107-execution
	"$(UNAME107_PYTHON)" -I -S -B tools/run_disk_init_uname_runtime107_v1.py \
	  --build-report "$(UNAME107_OUTPUT)/report.json" --aggregate \
	  --execution "$(UNAME107_GUEST_OUTPUT)/report.json" --output "$(UNAME107_AGGREGATE_OUTPUT)"
