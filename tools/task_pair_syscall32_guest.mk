# SPDX-License-Identifier: GPL-2.0-only
# Explicit additive guest integration; original/default targets are untouched.
PYTHON ?= python3
TASK_PAIR_SYSCALL32_GUEST_ROOT ?= build/task-pair-syscall32-guests
TASK_PAIR_SYSCALL32_NATIVE_REPORT ?= build/task-pair-syscall32/native/report.json
QEMU ?= qemu-system-x86_64

.PHONY: check-task-pair-syscall32-guest-source prepare-task-pair-syscall32-guest-source build-task-pair-syscall32-guest prepare-task-pair-syscall32-guest-observation test-task-pair-syscall32-guest verify-task-pair-syscall32-guest

check-task-pair-syscall32-guest-source:
	$(PYTHON) -I -S -B tools/generate_task_pair_syscall32_guest.py --check
	$(PYTHON) -I -S -B tests/test_task_pair_syscall32_guest_source.py
	$(PYTHON) -I -S -B tests/test_task_pair_syscall32_tr_cache.py --output "$(TASK_PAIR_SYSCALL32_GUEST_ROOT)/tr-text"
	$(PYTHON) -I -S -B tests/test_task_pair_syscall32_qmp_stdio.py --output "$(TASK_PAIR_SYSCALL32_GUEST_ROOT)/qmp-stdio"

prepare-task-pair-syscall32-guest-source:
	$(PYTHON) -I -S -B tests/task_pair_syscall32_guest_build_support.py --prepare-only --output "$(TASK_PAIR_SYSCALL32_GUEST_ROOT)/prepared"

build-task-pair-syscall32-guest:
	$(PYTHON) -I -S -B tests/task_pair_syscall32_guest_build_support.py --native-report "$(TASK_PAIR_SYSCALL32_NATIVE_REPORT)" --output "$(TASK_PAIR_SYSCALL32_GUEST_ROOT)/images"

prepare-task-pair-syscall32-guest-observation:
	$(PYTHON) -I -S -B tests/test_task_pair_syscall32_guest.py --prepare-only --image-report "$(TASK_PAIR_SYSCALL32_GUEST_ROOT)/images/report.json" --output "$(TASK_PAIR_SYSCALL32_GUEST_ROOT)/models"

test-task-pair-syscall32-guest:
	$(PYTHON) -I -S -B tests/test_task_pair_syscall32_guest.py --image-report "$(TASK_PAIR_SYSCALL32_GUEST_ROOT)/images/report.json" --output "$(TASK_PAIR_SYSCALL32_GUEST_ROOT)/guests" --qemu-binary "$(QEMU)"

verify-task-pair-syscall32-guest:
	$(PYTHON) -I -S -B tests/test_task_pair_syscall32_guest.py --verify-existing "$(TASK_PAIR_SYSCALL32_GUEST_ROOT)/guests"
