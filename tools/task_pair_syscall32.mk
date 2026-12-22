# SPDX-License-Identifier: GPL-2.0-only
# Explicit additive component; no default runtime or original pair selection.
PYTHON ?= python3
CORE_COMPILER ?= $(HEPTA_COMPILER)
DISJOINT_COMPILER_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
TASK_PAIR_SYSCALL32_ROOT ?= build/task-pair-syscall32

.PHONY: check-task-pair-syscall32-source build-task-pair-syscall32-native test-task-pair-syscall32 verify-task-pair-syscall32-saved task-pair-syscall32-all

check-task-pair-syscall32-source:
	$(PYTHON) -I -S -B tools/generate_task_pair_syscall32.py
	$(PYTHON) -I -S -B tests/test_task_pair_syscall32.py --source-check

build-task-pair-syscall32-native:
	$(PYTHON) -I -S -B tests/task_pair_syscall32_build_support.py --output "$(TASK_PAIR_SYSCALL32_ROOT)/native" --core-compiler "$(CORE_COMPILER)" --disjoint-compiler-dir "$(DISJOINT_COMPILER_DIR)"

test-task-pair-syscall32:
	$(PYTHON) -I -S -B tests/test_task_pair_syscall32.py --native-report "$(TASK_PAIR_SYSCALL32_ROOT)/native/report.json" --output "$(TASK_PAIR_SYSCALL32_ROOT)/host"

verify-task-pair-syscall32-saved:
	$(PYTHON) -I -S -B tests/task_pair_syscall32_build_support.py --verify "$(TASK_PAIR_SYSCALL32_ROOT)/native/report.json"
	$(PYTHON) -I -S -B tests/test_task_pair_syscall32.py --verify-existing "$(TASK_PAIR_SYSCALL32_ROOT)/host"

task-pair-syscall32-all:
	$(MAKE) -f tools/task_pair_syscall32.mk check-task-pair-syscall32-source
	$(MAKE) -f tools/task_pair_syscall32.mk build-task-pair-syscall32-native
	$(MAKE) -f tools/task_pair_syscall32.mk test-task-pair-syscall32
	$(MAKE) -f tools/task_pair_syscall32.mk verify-task-pair-syscall32-saved
