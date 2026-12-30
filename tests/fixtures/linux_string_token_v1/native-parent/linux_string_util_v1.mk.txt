# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_string_util_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
STRING_UTIL_OUTPUT ?= build/native-linux-string-util-v1
STRING_UTIL_AUTHOR_REPORT ?= build/native-linux-string-util-v1-author.json
STRING_UTIL_BUILD_OUTPUT ?= build/native-linux-string-util-v1-build
STRING_UTIL_BUILD_REPORT ?=
STRING_UTIL_SAVED_REPORT ?= $(STRING_UTIL_OUTPUT)/report.json
STRING_UTIL_REPLAY_OUTPUT ?= build/native-linux-string-util-v1-replay

.PHONY: build-native-linux-string-util-v1 check-native-linux-string-util-v1 native-linux-string-util-v1 verify-native-linux-string-util-v1

build-native-linux-string-util-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_string_util_v1_native.py --build-only --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --output "$(STRING_UTIL_BUILD_OUTPUT)"

check-native-linux-string-util-v1:
	$(PYTHON) -I -S -B tools/author_linux_string_util_v1.py --check --report "$(STRING_UTIL_AUTHOR_REPORT)"

native-linux-string-util-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)" && test -n "$(STRING_UTIL_BUILD_REPORT)"
	$(PYTHON) -I -S -B tests/test_linux_string_util_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --build-report "$(STRING_UTIL_BUILD_REPORT)" --output "$(STRING_UTIL_OUTPUT)"

verify-native-linux-string-util-v1:
	$(PYTHON) -I -S -B tests/replay_linux_string_util_v1.py --report "$(STRING_UTIL_SAVED_REPORT)" --output "$(STRING_UTIL_REPLAY_OUTPUT)"
