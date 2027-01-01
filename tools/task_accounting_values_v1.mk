# Native ordinary accounting composition. These entries keep the two component
# contracts separate from current-task acquisition and production syscall routing.
TASK_ACCOUNTING_VALUES_PYTHON ?= /usr/bin/python3
TASK_ACCOUNTING_VALUES_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_ACCOUNTING_VALUES_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_ACCOUNTING_REAP_V1_OUTPUT ?= build/task-accounting-reap-v1
TASK_ACCOUNTING_REAP_V1_REPORT ?= $(TASK_ACCOUNTING_REAP_V1_OUTPUT)/report.json
TASK_TIMES_VALUES_V1_OUTPUT ?= build/task-times-values-v1
TASK_TIMES_VALUES_V1_REPORT ?= $(TASK_TIMES_VALUES_V1_OUTPUT)/report.json

.PHONY: qualify-task-accounting-values-v1 qualify-task-accounting-reap-v1 qualify-task-times-values-v1 replay-task-accounting-values-v1 replay-task-accounting-reap-v1 replay-task-times-values-v1

qualify-task-accounting-values-v1: qualify-task-accounting-reap-v1 qualify-task-times-values-v1

qualify-task-accounting-reap-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_accounting_reap_v1.py --core-compiler "$(TASK_ACCOUNTING_VALUES_CORE_COMPILER)" --disjoint-compiler-dir "$(TASK_ACCOUNTING_VALUES_DISJOINT_COMPILER_DIR)" --output "$(TASK_ACCOUNTING_REAP_V1_OUTPUT)"

qualify-task-times-values-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_times_values_v1_native.py --core-compiler "$(TASK_ACCOUNTING_VALUES_CORE_COMPILER)" --disjoint-compiler-dir "$(TASK_ACCOUNTING_VALUES_DISJOINT_COMPILER_DIR)" --output "$(TASK_TIMES_VALUES_V1_OUTPUT)"

replay-task-accounting-values-v1: replay-task-accounting-reap-v1 replay-task-times-values-v1

replay-task-accounting-reap-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_accounting_reap_v1.py --verify-only "$(TASK_ACCOUNTING_REAP_V1_REPORT)"

replay-task-times-values-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_times_values_v1_native.py --replay "$(TASK_TIMES_VALUES_V1_REPORT)"
