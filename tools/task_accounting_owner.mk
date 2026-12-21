# SPDX-License-Identifier: GPL-2.0-only
# Explicit additional entry point; the root default graph is unchanged.
TASK_ACCOUNTING_OWNER_OUTPUT ?= build/task-accounting-owner
.PHONY: test-task-accounting-owner
test-task-accounting-owner:
	python3 -I -S -B tests/test_task_accounting_owner.py --core-compiler "$(HEPTA_COMPILER)" --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" --output "$(TASK_ACCOUNTING_OWNER_OUTPUT)"
