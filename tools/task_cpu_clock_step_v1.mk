# SPDX-License-Identifier: GPL-2.0-only
# Invoke explicitly with make -f tools/task_cpu_clock_step_v1.mk.
CPU_CLOCK_STEP_PYTHON ?= /usr/bin/python3
CPU_CLOCK_STEP_OUTPUT ?= $(abspath ../heptakernel-cpu-clock-step-v1)

.PHONY: check-cpu-clock-step-capsule-v1 qualify-cpu-clock-step-v1 replay-cpu-clock-step-v1

check-cpu-clock-step-capsule-v1:
	test ! -e "$(CPU_CLOCK_STEP_OUTPUT)/unused-bytecode"
	$(CPU_CLOCK_STEP_PYTHON) -I -S -B -X "pycache_prefix=$(CPU_CLOCK_STEP_OUTPUT)/unused-bytecode" tools/restore_task_cpu_clock_step_toolchains_v1.py --check

qualify-cpu-clock-step-v1:
	test ! -e "$(CPU_CLOCK_STEP_OUTPUT)"
	mkdir -p "$(CPU_CLOCK_STEP_OUTPUT)"
	$(CPU_CLOCK_STEP_PYTHON) -I -S -B -X "pycache_prefix=$(CPU_CLOCK_STEP_OUTPUT)/unused-bytecode" tools/restore_task_cpu_clock_step_toolchains_v1.py --output "$(CPU_CLOCK_STEP_OUTPUT)/toolchains"
	$(CPU_CLOCK_STEP_PYTHON) -I -S -B -X "pycache_prefix=$(CPU_CLOCK_STEP_OUTPUT)/unused-bytecode" tests/test_task_cpu_clock_step_v1.py --core-compiler "$(CPU_CLOCK_STEP_OUTPUT)/toolchains/core/native-compiler-rebuilt-2" --disjoint-compiler-dir "$(CPU_CLOCK_STEP_OUTPUT)/toolchains/disjoint" --output "$(CPU_CLOCK_STEP_OUTPUT)/native"
	$(CPU_CLOCK_STEP_PYTHON) -I -S -B -X "pycache_prefix=$(CPU_CLOCK_STEP_OUTPUT)/unused-bytecode" tests/test_task_cpu_clock_step_v1.py --verify-only "$(CPU_CLOCK_STEP_OUTPUT)/native/report.json"
	$(CPU_CLOCK_STEP_PYTHON) -I -S -B -X "pycache_prefix=$(CPU_CLOCK_STEP_OUTPUT)/unused-bytecode" tests/test_task_cpu_clock_step_v1.py --saved-checks "$(CPU_CLOCK_STEP_OUTPUT)/native/report.json" --output "$(CPU_CLOCK_STEP_OUTPUT)/saved-checks"

# Saved replay has no build or restoration prerequisite.
replay-cpu-clock-step-v1:
	test ! -e "$(CPU_CLOCK_STEP_OUTPUT)/unused-bytecode"
	$(CPU_CLOCK_STEP_PYTHON) -I -S -B -X "pycache_prefix=$(CPU_CLOCK_STEP_OUTPUT)/unused-bytecode" tests/test_task_cpu_clock_step_v1.py --verify-only "$(CPU_CLOCK_STEP_OUTPUT)/native/report.json"
