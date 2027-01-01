# Complete runtime108 composition and original/new guest qualification.
# All outputs must be fresh and outside the source checkout.
GETRUSAGE_NOCHILD_PYTHON ?= /usr/bin/python3
GETRUSAGE_NOCHILD_CORE_COMPILER ?= build/core-compiler/native-compiler
GETRUSAGE_NOCHILD_DISJOINT_COMPILER_DIR ?= build/link-disjoint-compiler
GETRUSAGE_NOCHILD_USER_VIEWS_COMPILER_DIR ?= build/user-views-compiler
GETRUSAGE_NOCHILD_BASELINE_REPORT ?=
GETRUSAGE_NOCHILD_QEMU ?=
GETRUSAGE_NOCHILD_QEMU_BINARY ?=
GETRUSAGE_NOCHILD_OUTPUT ?= $(abspath ../heptakernel-getrusage-nochild-v1)
GETRUSAGE_NOCHILD_REPLAY_OUTPUT ?= $(GETRUSAGE_NOCHILD_OUTPUT)-replay

.PHONY: qualify-disk-init-getrusage-nochild-v1 replay-disk-init-getrusage-nochild-v1

qualify-disk-init-getrusage-nochild-v1:
	test -n "$(GETRUSAGE_NOCHILD_BASELINE_REPORT)"
	test -n "$(GETRUSAGE_NOCHILD_QEMU)"
	test -n "$(GETRUSAGE_NOCHILD_QEMU_BINARY)"
	test ! -e "$(GETRUSAGE_NOCHILD_OUTPUT)"
	mkdir -m 700 "$(GETRUSAGE_NOCHILD_OUTPUT)"
	"$(GETRUSAGE_NOCHILD_PYTHON)" -I -S -B tests/test_disk_init_getrusage_div_stack_v1.py
	"$(GETRUSAGE_NOCHILD_PYTHON)" -I -S -B tests/disk_init_getrusage_nochild_v1_build_support.py --core-compiler "$(GETRUSAGE_NOCHILD_CORE_COMPILER)" --disjoint-compiler-dir "$(GETRUSAGE_NOCHILD_DISJOINT_COMPILER_DIR)" --user-views-compiler-dir "$(GETRUSAGE_NOCHILD_USER_VIEWS_COMPILER_DIR)" --output "$(GETRUSAGE_NOCHILD_OUTPUT)/native"
	"$(GETRUSAGE_NOCHILD_PYTHON)" -I -S -B tools/build_disk_init_getrusage_nochild_runtime_v1.py --baseline-report "$(GETRUSAGE_NOCHILD_BASELINE_REPORT)" --candidate-report "$(GETRUSAGE_NOCHILD_OUTPUT)/native/report.json" --output "$(GETRUSAGE_NOCHILD_OUTPUT)/runtime"
	"$(GETRUSAGE_NOCHILD_PYTHON)" -I -S -B tools/freeze_disk_init_getrusage_nochild_execution_v1.py --build-report "$(GETRUSAGE_NOCHILD_OUTPUT)/runtime/report.json" --output "$(GETRUSAGE_NOCHILD_OUTPUT)/execution-clock.json"
	"$(GETRUSAGE_NOCHILD_PYTHON)" -I -S -B tools/run_disk_init_getrusage_nochild_retained_v1.py --build-report "$(GETRUSAGE_NOCHILD_OUTPUT)/runtime/report.json" --execution-clock "$(GETRUSAGE_NOCHILD_OUTPUT)/execution-clock.json" --qemu "$(GETRUSAGE_NOCHILD_QEMU)" --qemu-binary "$(GETRUSAGE_NOCHILD_QEMU_BINARY)" --suite all --output "$(GETRUSAGE_NOCHILD_OUTPUT)/retained"
	"$(GETRUSAGE_NOCHILD_PYTHON)" -I -S -B tools/run_disk_init_getrusage_nochild_runtime_v1.py --build-report "$(GETRUSAGE_NOCHILD_OUTPUT)/runtime/report.json" --execution-clock "$(GETRUSAGE_NOCHILD_OUTPUT)/execution-clock.json" --qemu "$(GETRUSAGE_NOCHILD_QEMU)" --qemu-binary "$(GETRUSAGE_NOCHILD_QEMU_BINARY)" --suite all --output "$(GETRUSAGE_NOCHILD_OUTPUT)/new-guests"
	"$(GETRUSAGE_NOCHILD_PYTHON)" -I -S -B tools/build_disk_init_getrusage_nochild_controls_v1.py --production-report "$(GETRUSAGE_NOCHILD_OUTPUT)/runtime/report.json" --output "$(GETRUSAGE_NOCHILD_OUTPUT)/controls"
	"$(GETRUSAGE_NOCHILD_PYTHON)" -I -S -B tools/run_disk_init_getrusage_nochild_controls_v1.py --control-manifest "$(GETRUSAGE_NOCHILD_OUTPUT)/controls/manifest.json" --qemu "$(GETRUSAGE_NOCHILD_QEMU)" --qemu-binary "$(GETRUSAGE_NOCHILD_QEMU_BINARY)" --output "$(GETRUSAGE_NOCHILD_OUTPUT)/control-guests"
	$(MAKE) --no-print-directory -f tools/disk_init_getrusage_nochild_v1.mk replay-disk-init-getrusage-nochild-v1

replay-disk-init-getrusage-nochild-v1:
	test ! -e "$(GETRUSAGE_NOCHILD_REPLAY_OUTPUT)"
	mkdir -m 700 "$(GETRUSAGE_NOCHILD_REPLAY_OUTPUT)"
	"$(GETRUSAGE_NOCHILD_PYTHON)" -I -S -B tools/run_disk_init_getrusage_nochild_retained_v1.py --build-report "$(GETRUSAGE_NOCHILD_OUTPUT)/runtime/report.json" --execution-clock "$(GETRUSAGE_NOCHILD_OUTPUT)/execution-clock.json" --aggregate --execution "$(GETRUSAGE_NOCHILD_OUTPUT)/retained/report.json" --output "$(GETRUSAGE_NOCHILD_REPLAY_OUTPUT)/retained"
	"$(GETRUSAGE_NOCHILD_PYTHON)" -I -S -B tools/run_disk_init_getrusage_nochild_runtime_v1.py --replay "$(GETRUSAGE_NOCHILD_OUTPUT)/new-guests/report.json"
	"$(GETRUSAGE_NOCHILD_PYTHON)" -I -S -B tools/run_disk_init_getrusage_nochild_controls_v1.py --replay "$(GETRUSAGE_NOCHILD_OUTPUT)/control-guests/report.json"
