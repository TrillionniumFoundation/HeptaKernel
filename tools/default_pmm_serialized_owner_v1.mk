# SPDX-License-Identifier: GPL-2.0-only
# Explicit opt-in original PMM serialized owner. No default dependencies.
DEFAULT_PMM_OWNER_PYTHON ?= python3
DEFAULT_PMM_OWNER_OUTPUT ?=
DEFAULT_PMM_OWNER_CORE_COMPILER ?=
DEFAULT_PMM_OWNER_KERNEL_COMPILER_DIR ?=
.PHONY: check-default-pmm-serialized-owner-v1-source build-default-pmm-serialized-owner-v1 verify-default-pmm-serialized-owner-v1 test-default-pmm-serialized-owner-v1
check-default-pmm-serialized-owner-v1-source:
	$(DEFAULT_PMM_OWNER_PYTHON) -I -S -B tools/default_pmm_serialized_owner_v1.py source
build-default-pmm-serialized-owner-v1:
	@test -n "$(DEFAULT_PMM_OWNER_OUTPUT)" -a -n "$(DEFAULT_PMM_OWNER_CORE_COMPILER)" -a -n "$(DEFAULT_PMM_OWNER_KERNEL_COMPILER_DIR)"
	$(DEFAULT_PMM_OWNER_PYTHON) -I -S -B tools/default_pmm_serialized_owner_v1.py build --output "$(DEFAULT_PMM_OWNER_OUTPUT)" --core-compiler "$(DEFAULT_PMM_OWNER_CORE_COMPILER)" --kernel-compiler-dir "$(DEFAULT_PMM_OWNER_KERNEL_COMPILER_DIR)"
verify-default-pmm-serialized-owner-v1:
	@test -n "$(DEFAULT_PMM_OWNER_OUTPUT)"
	$(DEFAULT_PMM_OWNER_PYTHON) -I -S -B tools/default_pmm_serialized_owner_v1.py verify --output "$(DEFAULT_PMM_OWNER_OUTPUT)"
test-default-pmm-serialized-owner-v1: verify-default-pmm-serialized-owner-v1
	$(DEFAULT_PMM_OWNER_PYTHON) -I -S -B tests/default_pmm_serialized_owner_boundaries.py "$(DEFAULT_PMM_OWNER_OUTPUT)"

DEFAULT_PMM_OWNER_CONTROL_OUTPUT ?=
.PHONY: test-default-pmm-serialized-owner-v1-controls
test-default-pmm-serialized-owner-v1-controls: verify-default-pmm-serialized-owner-v1
	@test -n "$(DEFAULT_PMM_OWNER_CONTROL_OUTPUT)" -a -n "$(DEFAULT_PMM_OWNER_CORE_COMPILER)" -a -n "$(DEFAULT_PMM_OWNER_KERNEL_COMPILER_DIR)"
	$(DEFAULT_PMM_OWNER_PYTHON) -I -S -B tests/default_pmm_serialized_owner_build_controls.py --output "$(DEFAULT_PMM_OWNER_CONTROL_OUTPUT)" --build "$(DEFAULT_PMM_OWNER_OUTPUT)" --core "$(DEFAULT_PMM_OWNER_CORE_COMPILER)" --kernel "$(DEFAULT_PMM_OWNER_KERNEL_COMPILER_DIR)"
