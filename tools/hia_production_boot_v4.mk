# SPDX-License-Identifier: GPL-2.0-only
# Standalone candidate: this file does not change Makefile's default target.
# Full qualification is bounded to fresh120's heap34/shared35/default24 matrices.
# A separate fresh120 umask19/45 gate assessment remains required for adoption.

HIA_PRODUCTION_V4_PYTHON ?= /usr/bin/python3
HIA_PRODUCTION_V4_OUTPUT ?= $(abspath ../heptakernel-production-kernel-v4)
HIA_PRODUCTION_V4_ADOPT_BUILD_REPORT ?=
HIA_PRODUCTION_V4_ADOPT_ADMISSION_REPORT ?=
HIA_PRODUCTION_V4_ADOPT_HEAP_REPORT ?=
HIA_PRODUCTION_V4_ADOPT_SHARED_VM_REPORT ?=
HIA_PRODUCTION_V4_ADOPT_DEFAULT_REPORT ?=

HIA_PRODUCTION_V4_ADOPT_ARGS = \
 $(if $(HIA_PRODUCTION_V4_ADOPT_BUILD_REPORT),--adopt-build-report "$(HIA_PRODUCTION_V4_ADOPT_BUILD_REPORT)") \
 $(if $(HIA_PRODUCTION_V4_ADOPT_ADMISSION_REPORT),--adopt-admission-report "$(HIA_PRODUCTION_V4_ADOPT_ADMISSION_REPORT)") \
 $(if $(HIA_PRODUCTION_V4_ADOPT_HEAP_REPORT),--adopt-heap-report "$(HIA_PRODUCTION_V4_ADOPT_HEAP_REPORT)") \
 $(if $(HIA_PRODUCTION_V4_ADOPT_SHARED_VM_REPORT),--adopt-shared-vm-report "$(HIA_PRODUCTION_V4_ADOPT_SHARED_VM_REPORT)") \
 $(if $(HIA_PRODUCTION_V4_ADOPT_DEFAULT_REPORT),--adopt-default-report "$(HIA_PRODUCTION_V4_ADOPT_DEFAULT_REPORT)")

.PHONY: production-kernel-v4 build-production-kernel-v4 execute-production-kernel-v4 \
 verify-production-kernel-v4 replay-production-kernel-v4 test-production-kernel-v4 \
 plan-production-kernel-v4 test-production-kernel-v4-data

production-kernel-v4:
	$(HIA_PRODUCTION_V4_PYTHON) -I -S -B tools/ensure_hia_production_boot_v4.py \
	 --output "$(HIA_PRODUCTION_V4_OUTPUT)" $(HIA_PRODUCTION_V4_ADOPT_ARGS)

build-production-kernel-v4: production-kernel-v4
execute-production-kernel-v4: production-kernel-v4
test-production-kernel-v4: production-kernel-v4

verify-production-kernel-v4:
	$(HIA_PRODUCTION_V4_PYTHON) -I -S -B tools/ensure_hia_production_boot_v4.py \
	 --verify-only "$(HIA_PRODUCTION_V4_OUTPUT)/report.json"

replay-production-kernel-v4: verify-production-kernel-v4

plan-production-kernel-v4:
	$(HIA_PRODUCTION_V4_PYTHON) -I -S -B tools/ensure_hia_production_boot_v4.py \
	 --plan-only --output "$(HIA_PRODUCTION_V4_OUTPUT)" $(HIA_PRODUCTION_V4_ADOPT_ARGS)

test-production-kernel-v4-data:
	$(HIA_PRODUCTION_V4_PYTHON) -I -S -B tests/test_hia_production_boot_v4.py -v
