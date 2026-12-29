# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_int_log_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
INT_LOG_OUTPUT ?= build/native-linux-int-log-v1
INT_LOG_AUTHOR_REPORT ?= build/native-linux-int-log-v1-author.json
INT_LOG_BUILD_REPORT ?=
INT_LOG_SAVED_REPORT ?= $(INT_LOG_OUTPUT)/report.json
INT_LOG_REPLAY_OUTPUT ?= build/native-linux-int-log-v1-replay

.PHONY: check-native-linux-int-log-v1 native-linux-int-log-v1 verify-native-linux-int-log-v1

check-native-linux-int-log-v1:
	$(PYTHON) -I -S -B tools/author_linux_int_log_v1.py --check --report "$(INT_LOG_AUTHOR_REPORT)"

native-linux-int-log-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_int_log_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" $(if $(strip $(INT_LOG_BUILD_REPORT)),--build-report "$(INT_LOG_BUILD_REPORT)",) --output "$(INT_LOG_OUTPUT)"

verify-native-linux-int-log-v1:
	$(PYTHON) -I -S -B tests/replay_linux_int_log_v1.py --report "$(INT_LOG_SAVED_REPORT)" --output "$(INT_LOG_REPLAY_OUTPUT)"
