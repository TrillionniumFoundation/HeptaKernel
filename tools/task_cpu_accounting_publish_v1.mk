# Ordinary CPU interval to accounting owner publication qualification.
# Clock authority, identity acquisition and runtime hooks are separate.
TASK_CPU_ACCOUNTING_PUBLISH_V1_OUTPUT ?= build/task-cpu-accounting-publish-v1
TASK_CPU_ACCOUNTING_PUBLISH_V1_REPORT ?= $(TASK_CPU_ACCOUNTING_PUBLISH_V1_OUTPUT)/report.json
TASK_CPU_ACCOUNTING_PUBLISH_V1_SAVED_OUTPUT ?= $(TASK_CPU_ACCOUNTING_PUBLISH_V1_OUTPUT)-saved

.PHONY: qualify-task-cpu-accounting-publish-v1 replay-task-cpu-accounting-publish-v1 verify-task-cpu-accounting-publish-saved-v1

qualify-task-cpu-accounting-publish-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_cpu_accounting_publish_v1.py --core-compiler "$(TASK_ACCOUNTING_VALUES_CORE_COMPILER)" --disjoint-compiler-dir "$(TASK_ACCOUNTING_VALUES_DISJOINT_COMPILER_DIR)" --output "$(TASK_CPU_ACCOUNTING_PUBLISH_V1_OUTPUT)"

# Saved targets have no qualification prerequisite.
replay-task-cpu-accounting-publish-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_cpu_accounting_publish_v1.py --verify-only "$(TASK_CPU_ACCOUNTING_PUBLISH_V1_REPORT)"

verify-task-cpu-accounting-publish-saved-v1:
	"$(TASK_ACCOUNTING_VALUES_PYTHON)" -I -S -B tests/test_task_cpu_accounting_publish_v1.py --saved-checks "$(TASK_CPU_ACCOUNTING_PUBLISH_V1_REPORT)" --output "$(TASK_CPU_ACCOUNTING_PUBLISH_V1_SAVED_OUTPUT)"
