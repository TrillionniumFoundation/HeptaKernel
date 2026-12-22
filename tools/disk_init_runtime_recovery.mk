# SPDX-License-Identifier: GPL-2.0-only
# Explicit opt-in targets; this file is not included by the default build.
RECOVERY_PYTHON ?= python3
BASELINE_REPOSITORY ?=
BUILD_OUTPUT ?=
RECOVERY_OUTPUT ?=

.PHONY: help test-disk-init-runtime-recovery recover-disk-init-runtime-build resume-disk-init-runtime-build
help:
	@echo 'test-disk-init-runtime-recovery: synthetic protocol tests; zero kernel execution'
	@echo 'recover-disk-init-runtime-build: start with three explicit absolute paths'
	@echo 'resume-disk-init-runtime-build: verify and resume the same bound journal'
	@echo 'Set BASELINE_REPOSITORY, BUILD_OUTPUT, RECOVERY_OUTPUT; run from repository root.'

test-disk-init-runtime-recovery:
	$(RECOVERY_PYTHON) -I -S -B tests/test_disk_init_runtime_recovery.py -v

recover-disk-init-runtime-build:
	@test -n "$(BASELINE_REPOSITORY)" -a -n "$(BUILD_OUTPUT)" -a -n "$(RECOVERY_OUTPUT)" || { echo 'All three absolute paths are required.' >&2; exit 2; }
	$(RECOVERY_PYTHON) -I -S -B tools/recover_disk_init_runtime_build.py --baseline-repository "$(BASELINE_REPOSITORY)" --build-output "$(BUILD_OUTPUT)" --recovery-output "$(RECOVERY_OUTPUT)"

resume-disk-init-runtime-build:
	@test -n "$(BASELINE_REPOSITORY)" -a -n "$(BUILD_OUTPUT)" -a -n "$(RECOVERY_OUTPUT)" || { echo 'All three absolute paths are required.' >&2; exit 2; }
	$(RECOVERY_PYTHON) -I -S -B tools/recover_disk_init_runtime_build.py --baseline-repository "$(BASELINE_REPOSITORY)" --build-output "$(BUILD_OUTPUT)" --recovery-output "$(RECOVERY_OUTPUT)" --resume
