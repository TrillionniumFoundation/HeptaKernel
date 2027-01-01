# Compose the verified initial-task identity object onto the complete runtime108 graph.
# Every output is fresh and outside the frozen source checkout.
INITIAL_TASK_IDENTITY_PYTHON ?= /usr/bin/python3
INITIAL_TASK_IDENTITY_CORE_COMPILER ?= build/core-compiler/native-compiler
INITIAL_TASK_IDENTITY_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
INITIAL_TASK_IDENTITY_USER_VIEWS_COMPILER_DIR ?= build/user-views-compiler
INITIAL_TASK_IDENTITY_BASELINE_REPORT ?=
INITIAL_TASK_IDENTITY_QEMU ?=
INITIAL_TASK_IDENTITY_QEMU_BINARY ?=
INITIAL_TASK_IDENTITY_OUTPUT ?= $(abspath ../heptakernel-initial-task-identity-v1)
INITIAL_TASK_IDENTITY_REPLAY_OUTPUT ?= $(INITIAL_TASK_IDENTITY_OUTPUT)-replay

.PHONY: qualify-disk-init-initial-task-identity-v1 replay-disk-init-initial-task-identity-v1

qualify-disk-init-initial-task-identity-v1:
	test -n "$(INITIAL_TASK_IDENTITY_BASELINE_REPORT)"
	test -n "$(INITIAL_TASK_IDENTITY_QEMU)"
	test -n "$(INITIAL_TASK_IDENTITY_QEMU_BINARY)"
	test ! -e "$(INITIAL_TASK_IDENTITY_OUTPUT)"
	mkdir -m 700 "$(INITIAL_TASK_IDENTITY_OUTPUT)"
	"$(INITIAL_TASK_IDENTITY_PYTHON)" -I -S -B tests/test_disk_init_getrusage_div_stack_v1.py
	"$(INITIAL_TASK_IDENTITY_PYTHON)" -I -S -B tests/disk_init_getrusage_nochild_v1_build_support.py --core-compiler "$(INITIAL_TASK_IDENTITY_CORE_COMPILER)" --disjoint-compiler-dir "$(INITIAL_TASK_IDENTITY_DISJOINT_COMPILER_DIR)" --user-views-compiler-dir "$(INITIAL_TASK_IDENTITY_USER_VIEWS_COMPILER_DIR)" --output "$(INITIAL_TASK_IDENTITY_OUTPUT)/retained108-native"
	"$(INITIAL_TASK_IDENTITY_PYTHON)" -I -S -B tools/build_disk_init_getrusage_nochild_runtime_v1.py --baseline-report "$(INITIAL_TASK_IDENTITY_BASELINE_REPORT)" --candidate-report "$(INITIAL_TASK_IDENTITY_OUTPUT)/retained108-native/report.json" --output "$(INITIAL_TASK_IDENTITY_OUTPUT)/retained108-runtime"
	"$(INITIAL_TASK_IDENTITY_PYTHON)" -I -S -B tests/test_initial_task_identity_v1.py --core-compiler "$(INITIAL_TASK_IDENTITY_CORE_COMPILER)" --disjoint-compiler-dir "$(INITIAL_TASK_IDENTITY_DISJOINT_COMPILER_DIR)" --output "$(INITIAL_TASK_IDENTITY_OUTPUT)/identity-native"
	"$(INITIAL_TASK_IDENTITY_PYTHON)" -I -S -B tests/test_initial_task_identity_v1.py --verify-only "$(INITIAL_TASK_IDENTITY_OUTPUT)/identity-native/report.json" --negative-controls
	"$(INITIAL_TASK_IDENTITY_PYTHON)" -I -S -B tools/build_disk_init_initial_task_identity_runtime_v1.py --baseline-report "$(INITIAL_TASK_IDENTITY_OUTPUT)/retained108-runtime/report.json" --identity-report "$(INITIAL_TASK_IDENTITY_OUTPUT)/identity-native/report.json" --output "$(INITIAL_TASK_IDENTITY_OUTPUT)/runtime109"
	"$(INITIAL_TASK_IDENTITY_PYTHON)" -I -S -B tools/freeze_disk_init_initial_task_identity_execution_v1.py --build-report "$(INITIAL_TASK_IDENTITY_OUTPUT)/runtime109/report.json" --output "$(INITIAL_TASK_IDENTITY_OUTPUT)/execution-clock.json"
	"$(INITIAL_TASK_IDENTITY_PYTHON)" -I -S -B tools/run_disk_init_initial_task_identity_runtime_v1.py --build-report "$(INITIAL_TASK_IDENTITY_OUTPUT)/runtime109/report.json" --execution-clock "$(INITIAL_TASK_IDENTITY_OUTPUT)/execution-clock.json" --qemu "$(INITIAL_TASK_IDENTITY_QEMU)" --qemu-binary "$(INITIAL_TASK_IDENTITY_QEMU_BINARY)" --suite all --output "$(INITIAL_TASK_IDENTITY_OUTPUT)/new-guests"
	"$(INITIAL_TASK_IDENTITY_PYTHON)" -I -S -B tools/run_disk_init_initial_task_identity_retained_v1.py --build-report "$(INITIAL_TASK_IDENTITY_OUTPUT)/runtime109/report.json" --execution-clock "$(INITIAL_TASK_IDENTITY_OUTPUT)/execution-clock.json" --qemu "$(INITIAL_TASK_IDENTITY_QEMU)" --qemu-binary "$(INITIAL_TASK_IDENTITY_QEMU_BINARY)" --suite all --output "$(INITIAL_TASK_IDENTITY_OUTPUT)/retained"
	$(MAKE) --no-print-directory -f tools/disk_init_initial_task_identity_v1.mk replay-disk-init-initial-task-identity-v1

replay-disk-init-initial-task-identity-v1:
	test ! -e "$(INITIAL_TASK_IDENTITY_REPLAY_OUTPUT)"
	mkdir -m 700 "$(INITIAL_TASK_IDENTITY_REPLAY_OUTPUT)"
	"$(INITIAL_TASK_IDENTITY_PYTHON)" -I -S -B tools/run_disk_init_initial_task_identity_runtime_v1.py --replay "$(INITIAL_TASK_IDENTITY_OUTPUT)/new-guests/report.json"
	"$(INITIAL_TASK_IDENTITY_PYTHON)" -I -S -B tools/verify_disk_init_initial_task_identity_retained_v1.py --execution "$(INITIAL_TASK_IDENTITY_OUTPUT)/retained/report.json" --identity-execution "$(INITIAL_TASK_IDENTITY_OUTPUT)/new-guests/report.json" --output "$(INITIAL_TASK_IDENTITY_REPLAY_OUTPUT)/retained"
