# SPDX-License-Identifier: GPL-2.0-only
HIA_TASK_PAIR_WAIT4_V2_PYTHON ?= /usr/bin/python3
HIA_TASK_PAIR_WAIT4_V2_CORE_COMPILER ?= $(HEPTA_COMPILER)
HIA_TASK_PAIR_WAIT4_V2_DISJOINT_COMPILER_DIR ?=
HIA_TASK_PAIR_WAIT4_V2_OUTPUT ?= $(abspath ../heptakernel-task-pair-wait4-options-v2)
QEMU ?= qemu-system-x86_64

.PHONY: test-task-pair-wait4-options-v2 replay-task-pair-wait4-options-v2

# Fresh native graph, all 72 images, and all 144 actual PC/Q35 guests. The
# guest producer includes its complete independent saved observation reader.
test-task-pair-wait4-options-v2:
	@set -eu; \
	  core=$$(command -v "$(HIA_TASK_PAIR_WAIT4_V2_CORE_COMPILER)"); \
	  qemu=$$(command -v "$(QEMU)"); \
	  test -n "$(HIA_TASK_PAIR_WAIT4_V2_DISJOINT_COMPILER_DIR)" || { \
	    echo 'Set HIA_TASK_PAIR_WAIT4_V2_DISJOINT_COMPILER_DIR to the qualified disjoint profile.' >&2; exit 1; }; \
	  LC_ALL=C LANG=C $(HIA_TASK_PAIR_WAIT4_V2_PYTHON) -I -S -B tests/task_pair_wait4_options_v2_native.py \
	    --output "$(HIA_TASK_PAIR_WAIT4_V2_OUTPUT)/native" \
	    --core-compiler "$$core" \
	    --disjoint-compiler-dir "$(HIA_TASK_PAIR_WAIT4_V2_DISJOINT_COMPILER_DIR)"; \
	  LC_ALL=C LANG=C $(HIA_TASK_PAIR_WAIT4_V2_PYTHON) -I -S -B tests/task_pair_wait4_options_v2_build.py \
	    --output "$(HIA_TASK_PAIR_WAIT4_V2_OUTPUT)/images" \
	    --native-report "$(HIA_TASK_PAIR_WAIT4_V2_OUTPUT)/native/report.json"; \
	  LC_ALL=C LANG=C $(HIA_TASK_PAIR_WAIT4_V2_PYTHON) -I -S -B tests/test_task_pair_wait4_options_v2_guest.py \
	    --output "$(HIA_TASK_PAIR_WAIT4_V2_OUTPUT)/execution" \
	    --image-report "$(HIA_TASK_PAIR_WAIT4_V2_OUTPUT)/images/report.json" \
	    --qemu "$$qemu"

replay-task-pair-wait4-options-v2:
	LC_ALL=C LANG=C $(HIA_TASK_PAIR_WAIT4_V2_PYTHON) -I -S -B tests/test_task_pair_wait4_options_v2_guest.py \
	  --replay "$(HIA_TASK_PAIR_WAIT4_V2_OUTPUT)/execution"
