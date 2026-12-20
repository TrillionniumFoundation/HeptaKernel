# Independent opt-in stages. No existing default or router target is changed.
TASK_RUSAGE_ADJUSTED_SNAPSHOT_PYTHON ?= python3.12
TASK_RUSAGE_ADJUSTED_SNAPSHOT_CORE_COMPILER ?= build/core-compiler/native-compiler
TASK_RUSAGE_ADJUSTED_SNAPSHOT_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
TASK_RUSAGE_ADJUSTED_SNAPSHOT_PREPARED_OUTPUT ?= build/task-rusage-adjusted-snapshot-prepared
TASK_RUSAGE_ADJUSTED_SNAPSHOT_NATIVE_OUTPUT ?= build/task-rusage-adjusted-snapshot-native
TASK_RUSAGE_ADJUSTED_SNAPSHOT_NATIVE_REPORT ?= $(TASK_RUSAGE_ADJUSTED_SNAPSHOT_NATIVE_OUTPUT)/report.json
TASK_RUSAGE_ADJUSTED_SNAPSHOT_STACK_CONTROLS_OUTPUT ?= $(TASK_RUSAGE_ADJUSTED_SNAPSHOT_NATIVE_OUTPUT)-stack-controls
TASK_RUSAGE_ADJUSTED_SNAPSHOT_HOST_OUTPUT ?= build/task-rusage-adjusted-snapshot-host
TASK_RUSAGE_ADJUSTED_SNAPSHOT_HOST_REPORT ?= $(TASK_RUSAGE_ADJUSTED_SNAPSHOT_HOST_OUTPUT)/report.json
TASK_RUSAGE_ADJUSTED_SNAPSHOT_TIMEOUT ?= timeout
TASK_RUSAGE_ADJUSTED_SNAPSHOT_HOST_SECONDS ?= 3600

.PHONY: check-task-rusage-adjusted-snapshot-source check-task-rusage-adjusted-snapshot-stack-model prepare-task-rusage-adjusted-snapshot build-task-rusage-adjusted-snapshot-native verify-task-rusage-adjusted-snapshot-native test-task-rusage-adjusted-snapshot verify-task-rusage-adjusted-snapshot-saved

check-task-rusage-adjusted-snapshot-source:
	"$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_PYTHON)" -I -S -B tools/author_task_rusage_adjusted_snapshot.py \
	  --check src/task_rusage_adjusted_snapshot.hepta

prepare-task-rusage-adjusted-snapshot:
	"$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_PYTHON)" -I -S -B tests/test_task_rusage_adjusted_snapshot.py \
	  --prepare-only --output "$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_PREPARED_OUTPUT)"

check-task-rusage-adjusted-snapshot-stack-model:
	"$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_PYTHON)" -I -S -B tests/test_stack_unsigned_core_arithmetic.py \
	  --output "$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_STACK_CONTROLS_OUTPUT)"

build-task-rusage-adjusted-snapshot-native: check-task-rusage-adjusted-snapshot-stack-model
	"$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_PYTHON)" -I -S -B tests/task_rusage_adjusted_snapshot_build_support.py \
	  --core-compiler "$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_NATIVE_OUTPUT)"

verify-task-rusage-adjusted-snapshot-native:
	"$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_PYTHON)" -I -S -B tests/task_rusage_adjusted_snapshot_build_support.py \
	  --verify-only "$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_NATIVE_REPORT)"

test-task-rusage-adjusted-snapshot:
	"$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_TIMEOUT)" --signal=TERM --kill-after=30s "$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_HOST_SECONDS)s" \
	  "$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_PYTHON)" -I -S -B tests/test_task_rusage_adjusted_snapshot.py \
	  --native-report "$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_NATIVE_REPORT)" \
	  --output "$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_HOST_OUTPUT)"

verify-task-rusage-adjusted-snapshot-saved:
	"$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_PYTHON)" -I -S -B tests/test_task_rusage_adjusted_snapshot.py \
	  --verify-only "$(TASK_RUSAGE_ADJUSTED_SNAPSHOT_HOST_REPORT)"

