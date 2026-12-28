# SPDX-License-Identifier: GPL-2.0-only
# Native HIA complete-ring prefix transfer, with independent saved replay.
LINUX_LIST_CUT_BEFORE_V1_CORE_COMPILER ?=
LINUX_LIST_CUT_BEFORE_V1_DISJOINT_DIR ?=
LINUX_LIST_CUT_BEFORE_V1_OUTPUT ?= $(abspath build/linux-list-cut-before-v1-native)
LINUX_LIST_CUT_BEFORE_V1_REPORT ?= $(LINUX_LIST_CUT_BEFORE_V1_OUTPUT)/report.json

.PHONY: test-linux-list-cut-before-v1-source test-linux-list-cut-before-v1-native verify-linux-list-cut-before-v1-native
test-linux-list-cut-before-v1-source:
	$(PYTHON) -I -S -B tools/author_linux_list_cut_before_v1.py --check

test-linux-list-cut-before-v1-native: test-linux-list-cut-before-v1-source
	$(if $(strip $(LINUX_LIST_CUT_BEFORE_V1_CORE_COMPILER)),,$(error Set LINUX_LIST_CUT_BEFORE_V1_CORE_COMPILER to the pinned core executable))
	$(if $(strip $(LINUX_LIST_CUT_BEFORE_V1_DISJOINT_DIR)),,$(error Set LINUX_LIST_CUT_BEFORE_V1_DISJOINT_DIR to the qualified disjoint directory))
	$(PYTHON) -I -S -B tests/test_linux_list_cut_before_v1_native.py \
	  --core-compiler "$(LINUX_LIST_CUT_BEFORE_V1_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(LINUX_LIST_CUT_BEFORE_V1_DISJOINT_DIR)" \
	  --output "$(LINUX_LIST_CUT_BEFORE_V1_OUTPUT)"

verify-linux-list-cut-before-v1-native:
	$(PYTHON) -I -S -B tests/test_linux_list_cut_before_v1_native.py --verify-only "$(LINUX_LIST_CUT_BEFORE_V1_REPORT)"
