# SPDX-License-Identifier: GPL-2.0-only
COLD_MEMORY_PYTHON ?= /usr/bin/python3
COLD_MEMORY_TARGET ?= memory
COLD_MEMORY_BASELINE ?= $(abspath ../heptakernel-production-kernel-v1)/report.json
COLD_MEMORY_TOOLCHAINS ?= $(abspath ../heptakernel-production-kernel-v1)/toolchains/report.json
COLD_MEMORY_QEMU ?= $(abspath ../heptakernel-qualified-qemu)/runtime/run-qemu
COLD_MEMORY_QEMU_BINARY ?= $(abspath ../heptakernel-qualified-qemu)/runtime/usr/bin/qemu-system-x86_64
COLD_MEMORY_OUTPUT ?= $(abspath ../heptakernel-cold-memory-v1)
COLD_MEMORY_VERIFICATION ?= $(abspath ../heptakernel-cold-memory-v1-replay)
COLD_MEMORY_PAGING_COMPONENT ?=
COLD_MEMORY_PAGING_REPLAY ?=
COLD_MEMORY_COMMIT_COMPONENT ?=
COLD_MEMORY_COMMIT_REPLAY ?=

.PHONY: test-cold-memory-pipeline qualify-cold-memory-runtime verify-cold-memory-runtime

test-cold-memory-pipeline:
	$(COLD_MEMORY_PYTHON) -I -S -B tests/test_hia_cold_memory_runtime_pipeline_v1.py

qualify-cold-memory-runtime:
	$(COLD_MEMORY_PYTHON) -I -S -B tools/qualify_hia_cold_memory_runtime_v1.py \
	  --target "$(COLD_MEMORY_TARGET)" --baseline-entry-report "$(COLD_MEMORY_BASELINE)" \
	  --toolchain-report "$(COLD_MEMORY_TOOLCHAINS)" --qemu "$(COLD_MEMORY_QEMU)" \
	  --qemu-binary "$(COLD_MEMORY_QEMU_BINARY)" --output "$(COLD_MEMORY_OUTPUT)" \
	  $(if $(strip $(COLD_MEMORY_PAGING_COMPONENT)),--paging-component-report "$(COLD_MEMORY_PAGING_COMPONENT)",) \
	  $(if $(strip $(COLD_MEMORY_PAGING_REPLAY)),--paging-component-replay-report "$(COLD_MEMORY_PAGING_REPLAY)",) \
	  $(if $(strip $(COLD_MEMORY_COMMIT_COMPONENT)),--memory-component-report "$(COLD_MEMORY_COMMIT_COMPONENT)",) \
	  $(if $(strip $(COLD_MEMORY_COMMIT_REPLAY)),--memory-component-replay-report "$(COLD_MEMORY_COMMIT_REPLAY)",)

verify-cold-memory-runtime:
	$(COLD_MEMORY_PYTHON) -I -S -B tools/qualify_hia_cold_memory_runtime_v1.py \
	  --verify-only "$(COLD_MEMORY_OUTPUT)/report.json" \
	  --verification-output "$(COLD_MEMORY_VERIFICATION)"
