# SPDX-License-Identifier: GPL-2.0-only
# Explicit entry; the production Make default is unchanged.
CPU_CLOCK_ACCOUNT_PYTHON ?= /usr/bin/python3
CPU_CLOCK_ACCOUNT_OUTPUT ?= $(abspath ../heptakernel-cpu-clock-account-v1)

.PHONY: qualify-cpu-clock-account-v1 replay-cpu-clock-account-v1

qualify-cpu-clock-account-v1:
	test ! -e "$(CPU_CLOCK_ACCOUNT_OUTPUT)"
	mkdir -p "$(CPU_CLOCK_ACCOUNT_OUTPUT)"
	$(CPU_CLOCK_ACCOUNT_PYTHON) -I -S -B -X "pycache_prefix=$(CPU_CLOCK_ACCOUNT_OUTPUT)/unused-bytecode" tools/restore_task_cpu_clock_step_toolchains_v1.py --output "$(CPU_CLOCK_ACCOUNT_OUTPUT)/toolchains"
	$(CPU_CLOCK_ACCOUNT_PYTHON) -I -S -B -X "pycache_prefix=$(CPU_CLOCK_ACCOUNT_OUTPUT)/unused-bytecode" tests/test_task_cpu_clock_account_v1.py --core-compiler "$(CPU_CLOCK_ACCOUNT_OUTPUT)/toolchains/core/native-compiler-rebuilt-2" --disjoint-compiler-dir "$(CPU_CLOCK_ACCOUNT_OUTPUT)/toolchains/disjoint" --output "$(CPU_CLOCK_ACCOUNT_OUTPUT)/native"
	$(CPU_CLOCK_ACCOUNT_PYTHON) -I -S -B -X "pycache_prefix=$(CPU_CLOCK_ACCOUNT_OUTPUT)/unused-bytecode" tests/test_task_cpu_clock_account_v1.py --verify-only "$(CPU_CLOCK_ACCOUNT_OUTPUT)/native/report.json"
	$(CPU_CLOCK_ACCOUNT_PYTHON) -I -S -B -X "pycache_prefix=$(CPU_CLOCK_ACCOUNT_OUTPUT)/unused-bytecode" tests/test_task_cpu_clock_account_v1.py --saved-checks "$(CPU_CLOCK_ACCOUNT_OUTPUT)/native/report.json" --output "$(CPU_CLOCK_ACCOUNT_OUTPUT)/saved-checks"

# This saved-data entry never depends on restoration, compilation or execution.
replay-cpu-clock-account-v1:
	test ! -e "$(CPU_CLOCK_ACCOUNT_OUTPUT)/unused-bytecode"
	$(CPU_CLOCK_ACCOUNT_PYTHON) -I -S -B -X "pycache_prefix=$(CPU_CLOCK_ACCOUNT_OUTPUT)/unused-bytecode" tests/test_task_cpu_clock_account_v1.py --verify-only "$(CPU_CLOCK_ACCOUNT_OUTPUT)/native/report.json"
