# SPDX-License-Identifier: GPL-2.0-only
# Explicit aggregate SOURCE entry. No default kernel/native/guest target.
PYTHON ?= python3
TASK_AGGREGATE_SOURCE_OUTPUT ?=

.PHONY: check-task-aggregate-source
check-task-aggregate-source:
	@test -n "$(TASK_AGGREGATE_SOURCE_OUTPUT)" || { echo "Set TASK_AGGREGATE_SOURCE_OUTPUT to a fresh absolute directory outside the checkout" >&2; exit 2; }
	$(PYTHON) -I -S -B tools/run_task_aggregate_source_ci.py --output "$(TASK_AGGREGATE_SOURCE_OUTPUT)"
