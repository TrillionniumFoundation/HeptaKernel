# SPDX-License-Identifier: GPL-2.0-only
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
CRC64_NATIVE_BUILD_REPORT ?=
CRC64_REFERENCE_REPORT ?=
CRC64_OUTPUT ?= $(abspath ../native-linux-crc64-v1)

.PHONY: check-linux-crc64-v1 native-linux-crc64-v1 replay-linux-crc64-v1

check-linux-crc64-v1:
	$(PYTHON) -I -S -B tools/author_linux_crc64_v1.py

native-linux-crc64-v1:
	$(PYTHON) -I -S -B tests/test_linux_crc64_v1_native.py --output "$(CRC64_OUTPUT)" $(if $(strip $(CRC64_NATIVE_BUILD_REPORT)),--native-build-report "$(CRC64_NATIVE_BUILD_REPORT)",--core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)") $(if $(strip $(CRC64_REFERENCE_REPORT)),--reference-report "$(CRC64_REFERENCE_REPORT)",)

replay-linux-crc64-v1:
	$(PYTHON) -I -S -B tests/replay_linux_crc64_v1.py --report "$(CRC64_OUTPUT)/report.json"
