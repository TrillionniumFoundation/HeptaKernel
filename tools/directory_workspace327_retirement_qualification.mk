# SPDX-License-Identifier: GPL-2.0-only
# Ordinary qualification only; distinct from the published source-only targets.
PYTHON ?= python3
DIRECTORY_WORKSPACE327_RETIREMENT_CORE_COMPILER ?= .toolchain/core-compiler/native-compiler-rebuilt-2
DIRECTORY_WORKSPACE327_RETIREMENT_DISJOINT_COMPILER_DIR ?= .toolchain/disjoint-compiler
DIRECTORY_WORKSPACE327_RETIREMENT_VIEWS_COMPILER_DIR ?= .toolchain/views-compiler
DIRECTORY_WORKSPACE327_RETIREMENT_NATIVE_OUTPUT ?= build/directory-workspace327-retirement-native
DIRECTORY_WORKSPACE327_RETIREMENT_SAVED_OUTPUT ?= build/directory-workspace327-retirement-saved

.PHONY: test-directory-workspace327-retirement-native verify-directory-workspace327-retirement-saved

test-directory-workspace327-retirement-native:
	$(PYTHON) -I -S -B tests/test_directory_workspace327_retirement.py --core-compiler "$(DIRECTORY_WORKSPACE327_RETIREMENT_CORE_COMPILER)" --disjoint-compiler-dir "$(DIRECTORY_WORKSPACE327_RETIREMENT_DISJOINT_COMPILER_DIR)" --views-compiler-dir "$(DIRECTORY_WORKSPACE327_RETIREMENT_VIEWS_COMPILER_DIR)" --output "$(DIRECTORY_WORKSPACE327_RETIREMENT_NATIVE_OUTPUT)"

verify-directory-workspace327-retirement-saved:
	$(PYTHON) -I -S -B tests/test_directory_workspace327_retirement.py --verify-only "$(DIRECTORY_WORKSPACE327_RETIREMENT_NATIVE_OUTPUT)/report.json" --output "$(DIRECTORY_WORKSPACE327_RETIREMENT_SAVED_OUTPUT)"
