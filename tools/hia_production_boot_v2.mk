# SPDX-License-Identifier: GPL-2.0-only
HIA_PRODUCTION_V2_PYTHON ?= /usr/bin/python3
HIA_PRODUCTION_V2_OUTPUT ?= $(abspath ../heptakernel-production-kernel-v2)
HIA_PRODUCTION_V2_TOOLCHAIN_REPORT ?=
HIA_PRODUCTION_V2_ADOPT_BUILD_REPORT ?=
HIA_PRODUCTION_V2_EXECUTION ?= $(HIA_PRODUCTION_V2_OUTPUT)/execution
HIA_PRODUCTION_V2_AGGREGATE ?= $(HIA_PRODUCTION_V2_OUTPUT)/aggregate
HIA_PRODUCTION_V2_BINDINGS ?= $(HIA_PRODUCTION_V2_OUTPUT)/binding-controls.json
HIA_PRODUCTION_V2_DATA ?= $(HIA_PRODUCTION_V2_OUTPUT)/data-controls.json
QEMU ?= qemu-system-x86_64
QEMU_BINARY ?= $(QEMU)

.PHONY: production-kernel-v2 verify-production-kernel-v2 test-production-kernel-v2-driver
.PHONY: production-kernel-v2-bindings execute-production-kernel-v2 replay-production-kernel-v2 test-production-kernel-v2

production-kernel-v2:
	$(HIA_PRODUCTION_V2_PYTHON) -I -S -B tools/ensure_hia_production_boot_v2.py \
	  --output "$(HIA_PRODUCTION_V2_OUTPUT)" \
	  $(if $(strip $(HIA_PRODUCTION_V2_TOOLCHAIN_REPORT)),--toolchain-report "$(HIA_PRODUCTION_V2_TOOLCHAIN_REPORT)",) \
	  $(if $(strip $(HIA_PRODUCTION_V2_ADOPT_BUILD_REPORT)),--adopt-build-report "$(HIA_PRODUCTION_V2_ADOPT_BUILD_REPORT)",)

verify-production-kernel-v2:
	$(HIA_PRODUCTION_V2_PYTHON) -I -S -B tools/ensure_hia_production_boot_v2.py \
	  --verify-only "$(HIA_PRODUCTION_V2_OUTPUT)/report.json"

test-production-kernel-v2-driver:
	$(HIA_PRODUCTION_V2_PYTHON) -I -S -B tests/test_hia_production_boot_v2.py

production-kernel-v2-bindings: production-kernel-v2
	@set -eu; \
	  linked=$$($(HIA_PRODUCTION_V2_PYTHON) -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["kernel"]["linked"]["path"])' "$(HIA_PRODUCTION_V2_OUTPUT)/report.json"); \
	  image=$$($(HIA_PRODUCTION_V2_PYTHON) -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["kernel"]["image"]["path"])' "$(HIA_PRODUCTION_V2_OUTPUT)/report.json"); \
	  LC_ALL=C LANG=C $(HIA_PRODUCTION_V2_PYTHON) -I -S -B tests/test_disk_init_memory_commit_runtime_binding_v1.py \
	    --linked "$$linked" --image "$$image" --output "$(HIA_PRODUCTION_V2_BINDINGS)"; \
	  LC_ALL=C LANG=C $(HIA_PRODUCTION_V2_PYTHON) -I -S -B tests/test_disk_init_memory_commit_runtime_data_v1.py \
	    --output "$(HIA_PRODUCTION_V2_DATA)"

execute-production-kernel-v2: production-kernel-v2-bindings
	@set -eu; \
	  report=$$($(HIA_PRODUCTION_V2_PYTHON) -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["composition_report"]["path"])' "$(HIA_PRODUCTION_V2_OUTPUT)/report.json"); \
	  qemu=$$(command -v "$(QEMU)"); qemu_binary=$$(command -v "$(QEMU_BINARY)"); \
	  LC_ALL=C LANG=C $(HIA_PRODUCTION_V2_PYTHON) -I -S -B tools/run_disk_init_memory_commit_runtime_v1.py \
	    --build-report "$$report" --qemu "$$qemu" --qemu-binary "$$qemu_binary" \
	    --suite all --output "$(HIA_PRODUCTION_V2_EXECUTION)"

replay-production-kernel-v2:
	@set -eu; \
	  report=$$($(HIA_PRODUCTION_V2_PYTHON) -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["composition_report"]["path"])' "$(HIA_PRODUCTION_V2_OUTPUT)/report.json"); \
	  LC_ALL=C LANG=C $(HIA_PRODUCTION_V2_PYTHON) -I -S -B tools/run_disk_init_memory_commit_runtime_v1.py \
	    --aggregate --build-report "$$report" \
	    --execution "$(HIA_PRODUCTION_V2_EXECUTION)/report.json" --output "$(HIA_PRODUCTION_V2_AGGREGATE)"

test-production-kernel-v2: execute-production-kernel-v2
	$(MAKE) -f tools/hia_production_boot_v2.mk replay-production-kernel-v2
