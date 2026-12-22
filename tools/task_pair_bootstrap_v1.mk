# SPDX-License-Identifier: GPL-2.0-only
# Isolated genuine-boot paired metadata; original providers and targets remain.
PYTHON ?= python3
TASK_PAIR_BOOTSTRAP_V1_CORE ?=
TASK_PAIR_BOOTSTRAP_V1_VIEWS ?=
TASK_PAIR_BOOTSTRAP_V1_DISJOINT ?=
TASK_PAIR_BOOTSTRAP_V1_PAIR_OUTPUT ?= build/task-pair-bootstrap-v1/native
TASK_PAIR_BOOTSTRAP_V1_LEASE_REPORT ?=
TASK_PAIR_BOOTSTRAP_V1_RUNTIME_OUTPUT ?= build/task-pair-bootstrap-v1/runtime
TASK_PAIR_BOOTSTRAP_V1_GUEST_OUTPUT ?= build/task-pair-bootstrap-v1/guests
TASK_PAIR_BOOTSTRAP_V1_QEMU ?=
TASK_PAIR_BOOTSTRAP_V1_QEMU_BINARY ?=

.PHONY: native-task-pair-bootstrap-v1 check-native-task-pair-bootstrap-v1 task-pair-bootstrap-v1-runtime check-task-pair-bootstrap-v1-runtime guest-task-pair-bootstrap-v1 check-guest-task-pair-bootstrap-v1

native-task-pair-bootstrap-v1:
	$(PYTHON) -B tests/default_task_pool_pair_build_support.py --core-compiler "$(TASK_PAIR_BOOTSTRAP_V1_CORE)" --views-compiler-dir "$(TASK_PAIR_BOOTSTRAP_V1_VIEWS)" --disjoint-compiler-dir "$(TASK_PAIR_BOOTSTRAP_V1_DISJOINT)" --output "$(TASK_PAIR_BOOTSTRAP_V1_PAIR_OUTPUT)"

check-native-task-pair-bootstrap-v1:
	$(PYTHON) -B tests/default_task_pool_pair_build_support.py --verify-report "$(TASK_PAIR_BOOTSTRAP_V1_PAIR_OUTPUT)/report.json"

task-pair-bootstrap-v1-runtime:
	$(PYTHON) -B tools/build_disk_init_task_pair_bootstrap_v1_runtime.py --prior-report "$(TASK_PAIR_BOOTSTRAP_V1_LEASE_REPORT)" --pair-report "$(TASK_PAIR_BOOTSTRAP_V1_PAIR_OUTPUT)/report.json" --output "$(TASK_PAIR_BOOTSTRAP_V1_RUNTIME_OUTPUT)"

check-task-pair-bootstrap-v1-runtime:
	$(PYTHON) -B tools/build_disk_init_task_pair_bootstrap_v1_runtime.py --verify-report "$(TASK_PAIR_BOOTSTRAP_V1_RUNTIME_OUTPUT)/report.json"

guest-task-pair-bootstrap-v1:
	$(PYTHON) -B tests/test_guest_disk_init_task_pair_bootstrap_v1.py --runtime-report "$(TASK_PAIR_BOOTSTRAP_V1_RUNTIME_OUTPUT)/report.json" --qemu "$(TASK_PAIR_BOOTSTRAP_V1_QEMU)" --qemu-binary "$(TASK_PAIR_BOOTSTRAP_V1_QEMU_BINARY)" --output "$(TASK_PAIR_BOOTSTRAP_V1_GUEST_OUTPUT)"

check-guest-task-pair-bootstrap-v1:
	$(PYTHON) -B tests/replay_disk_init_task_pair_bootstrap_v1.py --report "$(TASK_PAIR_BOOTSTRAP_V1_GUEST_OUTPUT)/report.json"
