# SPDX-License-Identifier: GPL-2.0-only
# Supply complete admitted baseline/component reports and a fresh output root.
PYTHON ?= python3
QEMU ?= qemu-system-x86_64
QEMU_BINARY ?= $(QEMU)
HIA_ANON_CONFIG_ROOT ?= $(abspath ../heptakernel-anon-config-runtime-v1)
HIA_ANON_CONFIG_BASE_REPORT ?=
HIA_ANON_CONFIG_COMPONENT_REPORT ?=
HIA_ANON_CONFIG_COMPONENT_REPLAY ?=
HIA_ANON_CONFIG_BUILD ?= $(HIA_ANON_CONFIG_ROOT)/build
HIA_ANON_CONFIG_CONTROLS ?= $(HIA_ANON_CONFIG_ROOT)/binding-controls.json
HIA_ANON_CONFIG_EXECUTION ?= $(HIA_ANON_CONFIG_ROOT)/execution
HIA_ANON_CONFIG_AGGREGATE ?= $(HIA_ANON_CONFIG_ROOT)/aggregate
HIA_ANON_CONFIG_SUITE ?= all

.DEFAULT_GOAL := test-anon-config-runtime
.PHONY: check-anon-config-runtime-source build-anon-config-runtime verify-anon-config-runtime
.PHONY: test-anon-config-runtime-bindings execute-anon-config-runtime aggregate-anon-config-runtime
.PHONY: test-anon-config-runtime recheck-anon-config-runtime

check-anon-config-runtime-source:
	$(PYTHON) -I -S -B tools/author_disk_init_anon_config_boot_v1.py --check
	$(PYTHON) -I -S -B tools/run_disk_init_anon_config_runtime_v1.py --check-sources

build-anon-config-runtime: check-anon-config-runtime-source
	@test -n "$(HIA_ANON_CONFIG_BASE_REPORT)" || { echo "Set HIA_ANON_CONFIG_BASE_REPORT to a complete admitted runtime101 report." >&2; exit 2; }
	@test -n "$(HIA_ANON_CONFIG_COMPONENT_REPORT)" || { echo "Set HIA_ANON_CONFIG_COMPONENT_REPORT to a complete native configuration report." >&2; exit 2; }
	@test -n "$(HIA_ANON_CONFIG_COMPONENT_REPLAY)" || { echo "Set HIA_ANON_CONFIG_COMPONENT_REPLAY to its saved semantic replay report." >&2; exit 2; }
	$(PYTHON) -I -S -B tools/build_disk_init_anon_config_runtime_v1.py \
	  --baseline-report "$(HIA_ANON_CONFIG_BASE_REPORT)" \
	  --config-report "$(HIA_ANON_CONFIG_COMPONENT_REPORT)" \
	  --config-replay-report "$(HIA_ANON_CONFIG_COMPONENT_REPLAY)" \
	  --output "$(HIA_ANON_CONFIG_BUILD)"

verify-anon-config-runtime: build-anon-config-runtime
	$(PYTHON) -I -S -B tools/build_disk_init_anon_config_runtime_v1.py \
	  --verify-only "$(HIA_ANON_CONFIG_BUILD)/report.json"

test-anon-config-runtime-bindings: verify-anon-config-runtime
	$(PYTHON) -I -S -B tests/test_disk_init_anon_config_runtime_binding_v1.py \
	  --linked "$(HIA_ANON_CONFIG_BUILD)/guest.elf" \
	  --image "$(HIA_ANON_CONFIG_BUILD)/guest32.elf" --output "$(HIA_ANON_CONFIG_CONTROLS)"

execute-anon-config-runtime: test-anon-config-runtime-bindings
	@set -eu; \
	  qemu=$$(command -v "$(QEMU)"); qemu_binary=$$(command -v "$(QEMU_BINARY)"); \
	  $(PYTHON) -I -S -B tools/run_disk_init_anon_config_runtime_v1.py \
	    --build-report "$(HIA_ANON_CONFIG_BUILD)/report.json" \
	    --qemu "$$qemu" --qemu-binary "$$qemu_binary" \
	    --suite "$(HIA_ANON_CONFIG_SUITE)" --output "$(HIA_ANON_CONFIG_EXECUTION)"

aggregate-anon-config-runtime: execute-anon-config-runtime
	$(PYTHON) -I -S -B tools/run_disk_init_anon_config_runtime_v1.py \
	  --aggregate --build-report "$(HIA_ANON_CONFIG_BUILD)/report.json" \
	  --execution "$(HIA_ANON_CONFIG_EXECUTION)/report.json" \
	  --output "$(HIA_ANON_CONFIG_AGGREGATE)"

test-anon-config-runtime: aggregate-anon-config-runtime

# Check an existing complete build without compiling, linking or rerunning guests.
recheck-anon-config-runtime: check-anon-config-runtime-source
	$(PYTHON) -I -S -B tools/build_disk_init_anon_config_runtime_v1.py \
	  --verify-only "$(HIA_ANON_CONFIG_BUILD)/report.json"
