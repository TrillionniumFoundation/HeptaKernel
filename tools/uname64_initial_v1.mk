# SPDX-License-Identifier: GPL-2.0-only
PYTHON ?= python3
CORE_COMPILER ?=
DISJOINT_COMPILER_DIRECTORY ?=
UNAME64_INITIAL_OUTPUT ?= $(abspath ../heptakernel-uname64-initial-v1)
.PHONY: test-uname64-initial-source test-uname64-initial-native replay-uname64-initial-native
test-uname64-initial-source:
	$(PYTHON) -I -S -B tools/author_uname64_initial_v1.py
test-uname64-initial-native: test-uname64-initial-source
	$(PYTHON) -I -S -B tests/test_uname64_initial_v1_native.py \
	  --core-compiler "$(CORE_COMPILER)" \
	  --disjoint-compiler-directory "$(DISJOINT_COMPILER_DIRECTORY)" \
	  --output "$(UNAME64_INITIAL_OUTPUT)"
replay-uname64-initial-native:
	$(PYTHON) -I -S -B tests/test_uname64_initial_v1_native.py --replay "$(UNAME64_INITIAL_OUTPUT)/report.json"
