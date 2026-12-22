# SPDX-License-Identifier: GPL-2.0-only
# Explicit fixed two-root PIT guest; this fragment selects no default image.
# Invoke from the repository root with -f until separately included by Makefile.
PYTHON ?= python3
PIT_GUEST_ROOT ?= build/default-task-pit-guest
PIT_GUEST_NATIVE_REPORT ?= build/default-task-authority-pit-v2/native/report.json
PIT_GUEST_OBSERVE_ROOT ?= $(PIT_GUEST_ROOT)/observe
PIT_GUEST_OBSERVE_REPORT ?= $(PIT_GUEST_OBSERVE_ROOT)/report.json
PIT_GUEST_OUTPUT ?= $(PIT_GUEST_ROOT)/guest
PIT_GUEST_REPORT ?= $(PIT_GUEST_OUTPUT)/report.json
PIT_GUEST_KERNEL_COMPILER_DIR ?= $(HEPTA_KERNEL_COMPILER_DIR)
PIT_GUEST_IRQ_COMPILER_DIR ?= $(HEPTA_IRQ_SWITCH_COMPILER_DIR)
PIT_GUEST_COMPILER_MAP ?=
PIT_GUEST_QEMU ?=
PIT_GUEST_QEMU_BINARY ?=

pit_guest_require = $(if $(strip $($(1))),,$(error Set $(1) to an explicit qualified input path))

.PHONY: check-default-task-pit-guest-source build-default-task-irq-observe verify-default-task-irq-observe-saved test-default-task-pit-guest verify-default-task-pit-guest-saved default-task-pit-guest-all

check-default-task-pit-guest-source:
	$(PYTHON) -I -S -B tools/author_default_task_authority_pit_v2.py --check
	$(PYTHON) -I -S -B tests/test_default_task_authority_pit_v2.py
	$(PYTHON) -I -S -B tools/author_default_task_irq_observe.py --check
	$(PYTHON) -I -S -B tests/test_irq_switch_toolchain.py

build-default-task-irq-observe:
	$(call pit_guest_require,PIT_GUEST_KERNEL_COMPILER_DIR)
	$(PYTHON) -I -S -B tools/author_default_task_irq_observe.py \
		--kernel-compiler-dir "$(PIT_GUEST_KERNEL_COMPILER_DIR)" \
		--output "$(PIT_GUEST_OBSERVE_ROOT)"

verify-default-task-irq-observe-saved:
	$(PYTHON) -I -S -B tools/author_default_task_irq_observe.py \
		--verify "$(PIT_GUEST_OBSERVE_REPORT)"

# The runner admits each compiler against its own unchanged release lock.
# It runs every declared case on both pc and q35; no subset flags are forwarded.
test-default-task-pit-guest:
	$(call pit_guest_require,PIT_GUEST_COMPILER_MAP)
	$(call pit_guest_require,PIT_GUEST_IRQ_COMPILER_DIR)
	$(call pit_guest_require,PIT_GUEST_QEMU)
	$(call pit_guest_require,PIT_GUEST_QEMU_BINARY)
	$(PYTHON) -I -S -B tests/test_default_task_pit_guest.py \
		--native-report "$(PIT_GUEST_NATIVE_REPORT)" \
		--observe-report "$(PIT_GUEST_OBSERVE_REPORT)" \
		--compiler-map "$(PIT_GUEST_COMPILER_MAP)" \
		--irq-compiler-dir "$(PIT_GUEST_IRQ_COMPILER_DIR)" \
		--qemu "$(PIT_GUEST_QEMU)" --qemu-binary "$(PIT_GUEST_QEMU_BINARY)" \
		--output "$(PIT_GUEST_OUTPUT)"

verify-default-task-pit-guest-saved:
	$(PYTHON) -I -S -B tests/default_task_authority_pit_v2_build_support.py \
		--verify "$(PIT_GUEST_NATIVE_REPORT)"
	$(PYTHON) -I -S -B tools/author_default_task_irq_observe.py \
		--verify "$(PIT_GUEST_OBSERVE_REPORT)"
	$(PYTHON) -I -S -B tests/test_default_task_pit_guest.py \
		--verify "$(PIT_GUEST_REPORT)"

# Serial stages even when the caller supplies -j. Compiler recovery and the
# native authority build are separate prerequisites supplied by the caller.
default-task-pit-guest-all:
	+$(MAKE) -f tools/default_task_pit_guest.mk check-default-task-pit-guest-source
	+$(MAKE) -f tools/default_task_pit_guest.mk build-default-task-irq-observe
	+$(MAKE) -f tools/default_task_pit_guest.mk test-default-task-pit-guest
	+$(MAKE) -f tools/default_task_pit_guest.mk verify-default-task-pit-guest-saved
