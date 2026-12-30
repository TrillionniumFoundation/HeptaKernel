# SPDX-License-Identifier: GPL-2.0-only
# Run from repository root; correct build is explicitly reused by the campaign.
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
STRING_TOKEN_BUILD_OUTPUT ?= build/native-linux-string-token-v1-build
STRING_TOKEN_BUILD_REPORT ?=
STRING_TOKEN_OUTPUT ?= build/native-linux-string-token-v1
STRING_TOKEN_SAVED_REPORT ?= $(STRING_TOKEN_OUTPUT)/report.json
STRING_TOKEN_REPLAY_OUTPUT ?= build/native-linux-string-token-v1-replay

.PHONY: build-native-linux-string-token-v1 native-linux-string-token-v1 verify-native-linux-string-token-v1
build-native-linux-string-token-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_string_token_v1_native.py --build-only --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --output "$(STRING_TOKEN_BUILD_OUTPUT)"

native-linux-string-token-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)" && test -n "$(STRING_TOKEN_BUILD_REPORT)"
	$(PYTHON) -I -S -B tests/test_linux_string_token_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --build-report "$(STRING_TOKEN_BUILD_REPORT)" --output "$(STRING_TOKEN_OUTPUT)"

verify-native-linux-string-token-v1:
	$(PYTHON) -I -S -B tests/replay_linux_string_token_v1.py --report "$(STRING_TOKEN_SAVED_REPORT)" --output "$(STRING_TOKEN_REPLAY_OUTPUT)"
