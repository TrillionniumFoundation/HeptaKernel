PYTHON ?= python3
CORE_COMPILER ?=
VIEWS_COMPILER_DIR ?=
DISJOINT_COMPILER_DIR ?=
USER_VIEWS_COMPILER_DIR ?=
KERNEL_COMPILER_DIR ?=
GETRUSAGE_STACK_V2_ROOT ?= build/getrusage-stack-v2

STACK_V2_COMPILERS = --core-compiler "$(CORE_COMPILER)" --views-compiler-dir "$(VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(DISJOINT_COMPILER_DIR)" --user-views-compiler-dir "$(USER_VIEWS_COMPILER_DIR)" --kernel-compiler-dir "$(KERNEL_COMPILER_DIR)"

.PHONY: stack-v2-source stack-v2-native stack-v2-host stack-v2-replay stack-v2-all

stack-v2-source:
	$(PYTHON) -I -S -B tools/author_task_getrusage_stack_v2.py --check

stack-v2-native:
	$(PYTHON) -I -S -B tests/task_getrusage_stack_v2_build_support.py $(STACK_V2_COMPILERS) --output "$(GETRUSAGE_STACK_V2_ROOT)/native"

stack-v2-host:
	$(PYTHON) -I -S -B tests/test_task_getrusage_stack_v2.py --native-report "$(GETRUSAGE_STACK_V2_ROOT)/native/report.json" --output "$(GETRUSAGE_STACK_V2_ROOT)/host"

stack-v2-replay:
	$(PYTHON) -I -S -B tests/task_getrusage_stack_v2_build_support.py --verify-only "$(GETRUSAGE_STACK_V2_ROOT)/native/report.json"
	$(PYTHON) -I -S -B tests/test_task_getrusage_stack_v2.py --verify-only "$(GETRUSAGE_STACK_V2_ROOT)/host/report.json"

stack-v2-all:
	$(MAKE) -f tools/task_getrusage_stack_v2.mk stack-v2-source
	$(MAKE) -f tools/task_getrusage_stack_v2.mk stack-v2-native
	$(MAKE) -f tools/task_getrusage_stack_v2.mk stack-v2-host
	$(MAKE) -f tools/task_getrusage_stack_v2.mk stack-v2-replay
