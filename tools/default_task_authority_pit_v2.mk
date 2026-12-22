# SPDX-License-Identifier: GPL-2.0-only
# Additive default-frame PIT owner. These targets do not select a default image.
PYTHON ?= python3
PIT_V2_CORE_COMPILER ?= $(HEPTA_COMPILER)
PIT_V2_DISJOINT_COMPILER_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
PIT_V2_ROOT ?= build/default-task-authority-pit-v2
PIT_V2_NATIVE_REPORT ?= $(PIT_V2_ROOT)/native/report.json
PIT_V2_HOST_ROOT ?= $(PIT_V2_ROOT)/host

.PHONY: check-default-task-authority-pit-v2-source build-default-task-authority-pit-v2-native test-default-task-authority-pit-v2 verify-default-task-authority-pit-v2-saved default-task-authority-pit-v2-all

check-default-task-authority-pit-v2-source:
	$(PYTHON) -I -S -B tools/author_default_task_authority_pit_v2.py --check
	$(PYTHON) -I -S -B tests/test_default_task_authority_pit_v2.py

build-default-task-authority-pit-v2-native:
	$(PYTHON) -I -S -B tests/default_task_authority_pit_v2_build_support.py \
		--output "$(PIT_V2_ROOT)/native" \
		--core-compiler "$(PIT_V2_CORE_COMPILER)" \
		--disjoint-compiler-dir "$(PIT_V2_DISJOINT_COMPILER_DIR)"

test-default-task-authority-pit-v2:
	$(PYTHON) -I -S -B tests/native_default_task_authority_pit_v2.py \
		--native-report "$(PIT_V2_NATIVE_REPORT)" --output "$(PIT_V2_HOST_ROOT)"

verify-default-task-authority-pit-v2-saved:
	$(PYTHON) -I -S -B tests/default_task_authority_pit_v2_build_support.py \
		--verify "$(PIT_V2_NATIVE_REPORT)"
	$(PYTHON) -I -S -B tests/native_default_task_authority_pit_v2.py \
		--output "$(PIT_V2_HOST_ROOT)" --replay-only

default-task-authority-pit-v2-all:
	+$(MAKE) -f tools/default_task_authority_pit_v2.mk check-default-task-authority-pit-v2-source
	+$(MAKE) -f tools/default_task_authority_pit_v2.mk build-default-task-authority-pit-v2-native
	+$(MAKE) -f tools/default_task_authority_pit_v2.mk test-default-task-authority-pit-v2
	+$(MAKE) -f tools/default_task_authority_pit_v2.mk verify-default-task-authority-pit-v2-saved
