# Independent entry points; the existing main Makefile remains unchanged.
PYTHON ?= python3
TASK_PAIR_RUSAGE_OUT ?= build/task-pair-rusage
.PHONY: task-pair-rusage-source task-pair-rusage-prepare task-pair-rusage-native task-pair-rusage-host task-pair-rusage-saved
task-pair-rusage-source:
	$(PYTHON) -I -S -B tools/author_task_pair_rusage.py --check src/task_pair_rusage.hepta
task-pair-rusage-prepare:
	$(PYTHON) -I -S -B tests/test_task_pair_rusage.py --prepare-only --output $(TASK_PAIR_RUSAGE_OUT)/prepared
task-pair-rusage-native:
	$(PYTHON) -I -S -B tests/task_pair_rusage_build_support.py --core-compiler $(CORE_COMPILER) --disjoint-compiler-dir $(DISJOINT_COMPILER_DIR) --output $(TASK_PAIR_RUSAGE_OUT)/native
task-pair-rusage-host:
	$(PYTHON) -I -S -B tests/test_task_pair_rusage.py --native-report $(TASK_PAIR_RUSAGE_OUT)/native/report.json --output $(TASK_PAIR_RUSAGE_OUT)/host
task-pair-rusage-saved:
	$(PYTHON) -I -S -B tests/test_task_pair_rusage.py --verify-only $(TASK_PAIR_RUSAGE_OUT)/host/report.json
