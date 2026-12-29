# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with: make -f tools/linux_uuid_guid_v1.mk TARGET
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
UUID_GUID_OUTPUT ?= build/native-linux-uuid-guid-v1
UUID_GUID_AUTHOR_REPORT ?= build/native-linux-uuid-guid-v1-author.json
UUID_GUID_BUILD_OUTPUT ?= build/native-linux-uuid-guid-v1-build
UUID_GUID_BUILD_REPORT ?=
UUID_GUID_SAVED_REPORT ?= $(UUID_GUID_OUTPUT)/report.json
UUID_GUID_REPLAY_OUTPUT ?= build/native-linux-uuid-guid-v1-replay

.PHONY: build-native-linux-uuid-guid-v1 check-native-linux-uuid-guid-v1 native-linux-uuid-guid-v1 verify-native-linux-uuid-guid-v1

build-native-linux-uuid-guid-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)"
	$(PYTHON) -I -S -B tests/test_linux_uuid_guid_v1_native.py --build-only --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --output "$(UUID_GUID_BUILD_OUTPUT)"

check-native-linux-uuid-guid-v1:
	$(PYTHON) -I -S -B tools/author_linux_uuid_guid_v1.py --check --report "$(UUID_GUID_AUTHOR_REPORT)"

native-linux-uuid-guid-v1:
	@test -n "$(HIA_CORE_COMPILER)" && test -n "$(HIA_DISJOINT_COMPILER_DIR)" && test -n "$(UUID_GUID_BUILD_REPORT)"
	$(PYTHON) -I -S -B tests/test_linux_uuid_guid_v1_native.py --core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)" --build-report "$(UUID_GUID_BUILD_REPORT)" --output "$(UUID_GUID_OUTPUT)"

verify-native-linux-uuid-guid-v1:
	$(PYTHON) -I -S -B tests/replay_linux_uuid_guid_v1.py --report "$(UUID_GUID_SAVED_REPORT)" --output "$(UUID_GUID_REPLAY_OUTPUT)"
