# Independent opt-in stages; this fragment does not modify the root Makefile.
TASK_ACCOUNTING_LEAF_PYTHON ?= python3.12
TASK_ACCOUNTING_LEAF_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_ACCOUNTING_LEAF_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_ACCOUNTING_LEAF_PREPARED_OUTPUT ?= build/task-accounting-leaf-prepared
TASK_ACCOUNTING_LEAF_NATIVE_OUTPUT ?= build/task-accounting-leaf-native
TASK_ACCOUNTING_LEAF_NATIVE_REPORT ?= $(TASK_ACCOUNTING_LEAF_NATIVE_OUTPUT)/report.json
TASK_ACCOUNTING_LEAF_HOST_OUTPUT ?= build/task-accounting-leaf-host
TASK_ACCOUNTING_LEAF_HOST_REPORT ?= $(TASK_ACCOUNTING_LEAF_HOST_OUTPUT)/report.json
TASK_ACCOUNTING_LEAF_TIMEOUT ?= timeout
TASK_ACCOUNTING_LEAF_HOST_SECONDS ?= 600

.PHONY: check-task-accounting-leaf-source prepare-task-accounting-leaf build-task-accounting-leaf-native verify-task-accounting-leaf-native test-task-accounting-leaf verify-task-accounting-leaf-saved

check-task-accounting-leaf-source:
	"$(TASK_ACCOUNTING_LEAF_PYTHON)" -I -S -B tools/author_task_accounting_leaf.py \
	  --check src/task_accounting_leaf.hepta

prepare-task-accounting-leaf:
	"$(TASK_ACCOUNTING_LEAF_PYTHON)" -I -S -B tests/test_task_accounting_leaf.py \
	  --prepare-only --output "$(TASK_ACCOUNTING_LEAF_PREPARED_OUTPUT)"

build-task-accounting-leaf-native:
	"$(TASK_ACCOUNTING_LEAF_PYTHON)" -I -S -B tests/task_accounting_leaf_build_support.py \
	  --core-compiler "$(TASK_ACCOUNTING_LEAF_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(TASK_ACCOUNTING_LEAF_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_ACCOUNTING_LEAF_NATIVE_OUTPUT)"

verify-task-accounting-leaf-native:
	"$(TASK_ACCOUNTING_LEAF_PYTHON)" -I -S -B tests/task_accounting_leaf_build_support.py \
	  --verify-only "$(TASK_ACCOUNTING_LEAF_NATIVE_REPORT)"

test-task-accounting-leaf:
	"$(TASK_ACCOUNTING_LEAF_TIMEOUT)" --signal=TERM --kill-after=30s "$(TASK_ACCOUNTING_LEAF_HOST_SECONDS)s" \
	  "$(TASK_ACCOUNTING_LEAF_PYTHON)" -I -S -B tests/test_task_accounting_leaf.py \
	  --native-report "$(TASK_ACCOUNTING_LEAF_NATIVE_REPORT)" \
	  --output "$(TASK_ACCOUNTING_LEAF_HOST_OUTPUT)"

verify-task-accounting-leaf-saved:
	"$(TASK_ACCOUNTING_LEAF_PYTHON)" -I -S -B tests/test_task_accounting_leaf.py \
	  --verify-only "$(TASK_ACCOUNTING_LEAF_HOST_REPORT)"
