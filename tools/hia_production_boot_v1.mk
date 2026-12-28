# SPDX-License-Identifier: GPL-2.0-only
PYTHON ?= python3
QEMU ?= qemu-system-x86_64
QEMU_BINARY ?= $(QEMU)
HIA_PRODUCTION_OUTPUT ?= $(abspath ../heptakernel-production-kernel-v1)
HIA_PRODUCTION_TOOLCHAIN_REPORT ?=
HIA_PRODUCTION_ADOPT_BUILD_REPORT ?=
HIA_PRODUCTION_EXECUTION ?= $(HIA_PRODUCTION_OUTPUT)/execution
HIA_PRODUCTION_AGGREGATE ?= $(HIA_PRODUCTION_OUTPUT)/aggregate
HIA_PRODUCTION_CONTROLS ?= $(HIA_PRODUCTION_OUTPUT)/binding-controls.json

.PHONY: production-kernel verify-production-kernel production-kernel-bindings
.PHONY: execute-production-kernel replay-production-kernel test-production-kernel

production-kernel:
	$(PYTHON) -I -S -B tools/ensure_hia_production_boot_v1.py \
	  --output "$(HIA_PRODUCTION_OUTPUT)" \
	  $(if $(strip $(HIA_PRODUCTION_TOOLCHAIN_REPORT)),--toolchain-report "$(HIA_PRODUCTION_TOOLCHAIN_REPORT)",) \
	  $(if $(strip $(HIA_PRODUCTION_ADOPT_BUILD_REPORT)),--adopt-build-report "$(HIA_PRODUCTION_ADOPT_BUILD_REPORT)",)

verify-production-kernel:
	$(PYTHON) -I -S -B tools/ensure_hia_production_boot_v1.py \
	  --verify-only "$(HIA_PRODUCTION_OUTPUT)/report.json"

production-kernel-bindings: production-kernel
	@set -eu; \
	  linked=$$($(PYTHON) -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["kernel"]["linked"]["path"])' "$(HIA_PRODUCTION_OUTPUT)/report.json"); \
	  image=$$($(PYTHON) -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["kernel"]["image"]["path"])' "$(HIA_PRODUCTION_OUTPUT)/report.json"); \
	  $(PYTHON) -I -S -B tests/test_disk_init_anon_config_runtime_binding_v1.py \
	    --linked "$$linked" --image "$$image" --output "$(HIA_PRODUCTION_CONTROLS)"

execute-production-kernel: production-kernel-bindings
	@set -eu; \
	  report=$$($(PYTHON) -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["composition_report"]["path"])' "$(HIA_PRODUCTION_OUTPUT)/report.json"); \
	  qemu=$$(command -v "$(QEMU)"); qemu_binary=$$(command -v "$(QEMU_BINARY)"); \
	  $(PYTHON) -I -S -B tools/run_disk_init_anon_config_runtime_v1.py \
	    --build-report "$$report" --qemu "$$qemu" --qemu-binary "$$qemu_binary" \
	    --suite all --output "$(HIA_PRODUCTION_EXECUTION)"

replay-production-kernel:
	@set -eu; \
	  report=$$($(PYTHON) -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["composition_report"]["path"])' "$(HIA_PRODUCTION_OUTPUT)/report.json"); \
	  $(PYTHON) -I -S -B tools/run_disk_init_anon_config_runtime_v1.py \
	    --aggregate --build-report "$$report" \
	    --execution "$(HIA_PRODUCTION_EXECUTION)/report.json" --output "$(HIA_PRODUCTION_AGGREGATE)"

test-production-kernel: execute-production-kernel
	$(MAKE) -f tools/hia_production_boot_v1.mk replay-production-kernel
