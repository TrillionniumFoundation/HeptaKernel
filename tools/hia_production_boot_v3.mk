# SPDX-License-Identifier: GPL-2.0-only
HIA_PRODUCTION_V3_PYTHON ?= /usr/bin/python3
HIA_PRODUCTION_V3_OUTPUT ?= $(abspath ../heptakernel-production-kernel-v3)
HIA_PRODUCTION_V3_TOOLCHAIN_REPORT ?=
HIA_PRODUCTION_V3_ADOPT_BUILD_REPORT ?=
HIA_PRODUCTION_V3_EXECUTION ?= $(HIA_PRODUCTION_V3_OUTPUT)/execution
HIA_PRODUCTION_V3_AGGREGATE ?= $(HIA_PRODUCTION_V3_OUTPUT)/aggregate
QEMU ?= qemu-system-x86_64
QEMU_BINARY ?= $(QEMU)

.PHONY: production-kernel-v3 build-production-kernel-v3 verify-production-kernel-v3
.PHONY: test-production-kernel-v3-driver check-production-kernel-v3-sources
.PHONY: execute-production-kernel-v3 replay-production-kernel-v3 test-production-kernel-v3

production-kernel-v3:
	$(HIA_PRODUCTION_V3_PYTHON) -I -S -B tools/ensure_hia_production_boot_v3.py \
	  --output "$(HIA_PRODUCTION_V3_OUTPUT)" \
	  $(if $(strip $(HIA_PRODUCTION_V3_TOOLCHAIN_REPORT)),--toolchain-report "$(HIA_PRODUCTION_V3_TOOLCHAIN_REPORT)",) \
	  $(if $(strip $(HIA_PRODUCTION_V3_ADOPT_BUILD_REPORT)),--adopt-build-report "$(HIA_PRODUCTION_V3_ADOPT_BUILD_REPORT)",)

build-production-kernel-v3: production-kernel-v3

verify-production-kernel-v3:
	$(HIA_PRODUCTION_V3_PYTHON) -I -S -B tools/ensure_hia_production_boot_v3.py \
	  --verify-only "$(HIA_PRODUCTION_V3_OUTPUT)/report.json"

test-production-kernel-v3-driver:
	$(HIA_PRODUCTION_V3_PYTHON) -I -S -B tests/test_hia_production_boot_v3.py

check-production-kernel-v3-sources:
	$(HIA_PRODUCTION_V3_PYTHON) -I -S -B tools/run_disk_init_user_entry_runtime_v1.py --check-sources

execute-production-kernel-v3: production-kernel-v3 check-production-kernel-v3-sources
	@set -eu; \
	  report=$$($(HIA_PRODUCTION_V3_PYTHON) -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["composition_report"]["path"])' "$(HIA_PRODUCTION_V3_OUTPUT)/report.json"); \
	  qemu=$$(command -v "$(QEMU)"); qemu_binary=$$(command -v "$(QEMU_BINARY)"); \
	  LC_ALL=C LANG=C $(HIA_PRODUCTION_V3_PYTHON) -I -S -B tools/run_disk_init_user_entry_runtime_v1.py \
	    --build-report "$$report" --qemu "$$qemu" --qemu-binary "$$qemu_binary" \
	    --suite all --output "$(HIA_PRODUCTION_V3_EXECUTION)"

replay-production-kernel-v3:
	@set -eu; \
	  report=$$($(HIA_PRODUCTION_V3_PYTHON) -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["composition_report"]["path"])' "$(HIA_PRODUCTION_V3_OUTPUT)/report.json"); \
	  LC_ALL=C LANG=C $(HIA_PRODUCTION_V3_PYTHON) -I -S -B tools/run_disk_init_user_entry_runtime_v1.py \
	    --aggregate --build-report "$$report" \
	    --execution "$(HIA_PRODUCTION_V3_EXECUTION)/report.json" --output "$(HIA_PRODUCTION_V3_AGGREGATE)"

test-production-kernel-v3: execute-production-kernel-v3
	$(MAKE) -f tools/hia_production_boot_v3.mk replay-production-kernel-v3
