# SPDX-License-Identifier: GPL-2.0-only
HIA_WAIT4_OPTIONS_V2_PYTHON ?= /usr/bin/python3
HIA_WAIT4_OPTIONS_V2_CORE_COMPILER ?= $(HEPTA_COMPILER)
HIA_WAIT4_OPTIONS_V2_DISJOINT_COMPILER_DIR ?=
HIA_WAIT4_OPTIONS_V2_OUTPUT ?= $(abspath ../heptakernel-wait4-options-v2)

.PHONY: test-task-wait4-options-v2 replay-task-wait4-options-v2

# Run the actual HIA compiler, original two-object admission, native calls,
# real host Linux children, and the independent saved reader in that order.
test-task-wait4-options-v2:
	@set -eu; \
	  core=$$(command -v "$(HIA_WAIT4_OPTIONS_V2_CORE_COMPILER)"); \
	  test -n "$(HIA_WAIT4_OPTIONS_V2_DISJOINT_COMPILER_DIR)" || { \
	    echo 'Set HIA_WAIT4_OPTIONS_V2_DISJOINT_COMPILER_DIR to the qualified disjoint profile.' >&2; exit 1; }; \
	  LC_ALL=C LANG=C $(HIA_WAIT4_OPTIONS_V2_PYTHON) -I -S -B tests/test_task_wait4_plan_v2.py \
	    --core-compiler "$$core" \
	    --disjoint-compiler-dir "$(HIA_WAIT4_OPTIONS_V2_DISJOINT_COMPILER_DIR)" \
	    --output "$(HIA_WAIT4_OPTIONS_V2_OUTPUT)"
	$(MAKE) --no-print-directory replay-task-wait4-options-v2

replay-task-wait4-options-v2:
	LC_ALL=C LANG=C $(HIA_WAIT4_OPTIONS_V2_PYTHON) -I -S -B tests/replay_task_wait4_plan_v2.py \
	  "$(HIA_WAIT4_OPTIONS_V2_OUTPUT)/report.json"
