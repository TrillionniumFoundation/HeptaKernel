# Supplied-clock CPU interval numerical qualification only.
# Current-task authority, hardware clock sampling and runtime hooks are separate.
TASK_CPU_INTERVALS_V1_OUTPUT ?= build/task-cpu-intervals-v1
TASK_CPU_INTERVALS_V1_REPORT ?= $(TASK_CPU_INTERVALS_V1_OUTPUT)/report.json
TASK_CPU_INTERVALS_V1_SAVED_OUTPUT ?= $(TASK_CPU_INTERVALS_V1_OUTPUT)-saved

.PHONY: qualify-task-cpu-intervals-v1 replay-task-cpu-intervals-v1 verify-task-cpu-intervals-saved-v1

qualify-task-cpu-intervals-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_cpu_intervals_v1.py --core-compiler "$(TASK_ACCOUNTING_VALUES_CORE_COMPILER)" --disjoint-compiler-dir "$(TASK_ACCOUNTING_VALUES_DISJOINT_COMPILER_DIR)" --output "$(TASK_CPU_INTERVALS_V1_OUTPUT)"

# Saved targets deliberately have no qualification prerequisite.
replay-task-cpu-intervals-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_cpu_intervals_v1.py --verify-only "$(TASK_CPU_INTERVALS_V1_REPORT)"

verify-task-cpu-intervals-saved-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_cpu_intervals_v1.py --saved-checks "$(TASK_CPU_INTERVALS_V1_REPORT)" --output "$(TASK_CPU_INTERVALS_V1_SAVED_OUTPUT)"
