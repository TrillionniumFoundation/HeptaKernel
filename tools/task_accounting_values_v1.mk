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


# The options-aware composition retains the original v1 replay entry points.
TASK_ACCOUNTING_REAP_V2_OUTPUT ?= build/task-accounting-reap-options-v2
TASK_ACCOUNTING_REAP_V2_REPORT ?= $(TASK_ACCOUNTING_REAP_V2_OUTPUT)/report.json
TASK_ACCOUNTING_REAP_V2_SAVED_OUTPUT ?= $(TASK_ACCOUNTING_REAP_V2_OUTPUT)-saved

.PHONY: qualify-task-accounting-values-v2 qualify-task-accounting-reap-v2 replay-task-accounting-values-v2 replay-task-accounting-reap-v2 verify-task-accounting-reap-v2-saved

qualify-task-accounting-values-v2: qualify-task-accounting-values-v1 qualify-task-accounting-reap-v2

qualify-task-accounting-reap-v2:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_accounting_reap_v2.py --core-compiler "$(TASK_ACCOUNTING_VALUES_CORE_COMPILER)" --disjoint-compiler-dir "$(TASK_ACCOUNTING_VALUES_DISJOINT_COMPILER_DIR)" --output "$(TASK_ACCOUNTING_REAP_V2_OUTPUT)"

replay-task-accounting-values-v2: replay-task-accounting-values-v1 replay-task-accounting-reap-v2

replay-task-accounting-reap-v2:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_accounting_reap_v2.py --verify-only "$(TASK_ACCOUNTING_REAP_V2_REPORT)"

verify-task-accounting-reap-v2-saved:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_accounting_reap_saved_v2.py --report "$(TASK_ACCOUNTING_REAP_V2_REPORT)" --output "$(TASK_ACCOUNTING_REAP_V2_SAVED_OUTPUT)"

# Persistent initial-task identity shares the released ordinary compiler pair.
INITIAL_TASK_IDENTITY_V1_OUTPUT ?= build/initial-task-identity-v1
INITIAL_TASK_IDENTITY_V1_REPORT ?= $(INITIAL_TASK_IDENTITY_V1_OUTPUT)/report.json

.PHONY: qualify-initial-task-identity-v1 replay-initial-task-identity-v1 verify-initial-task-identity-saved-v1

qualify-initial-task-identity-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_initial_task_identity_v1.py --core-compiler "$(TASK_ACCOUNTING_VALUES_CORE_COMPILER)" --disjoint-compiler-dir "$(TASK_ACCOUNTING_VALUES_DISJOINT_COMPILER_DIR)" --output "$(INITIAL_TASK_IDENTITY_V1_OUTPUT)"

replay-initial-task-identity-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_initial_task_identity_v1.py --verify-only "$(INITIAL_TASK_IDENTITY_V1_REPORT)"

verify-initial-task-identity-saved-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_initial_task_identity_v1.py --verify-only "$(INITIAL_TASK_IDENTITY_V1_REPORT)" --negative-controls

# Supplied-clock numerical CPU intervals use the same released ordinary compilers.
include tools/task_cpu_intervals_v1.mk

# Exact fixed-epoch cycle conversion shares the released ordinary compilers.
include tools/hpet_epoch_ns_values_v1.mk

# Ordinary clock-domain composition shares the released ordinary compilers.
include tools/hpet_clock_domain_v1.mk

# CPU accounting publication shares the released ordinary compilers.
include tools/task_cpu_accounting_publish_v1.mk
