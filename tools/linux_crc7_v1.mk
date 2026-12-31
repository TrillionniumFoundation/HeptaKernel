# SPDX-License-Identifier: GPL-2.0-only
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
CRC7_NATIVE_BUILD_REPORT ?=
CRC7_REFERENCE_REPORT ?=
CRC7_OUTPUT ?= $(abspath ../native-linux-crc7-v1)

.PHONY: check-linux-crc7-v1 native-linux-crc7-v1 replay-linux-crc7-v1

check-linux-crc7-v1:
	$(PYTHON) -I -S -B tools/author_linux_crc7_v1.py

native-linux-crc7-v1:
	$(PYTHON) -I -S -B tests/test_linux_crc7_v1_native.py --output "$(CRC7_OUTPUT)" $(if $(strip $(CRC7_NATIVE_BUILD_REPORT)),--native-build-report "$(CRC7_NATIVE_BUILD_REPORT)",--core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)") $(if $(strip $(CRC7_REFERENCE_REPORT)),--reference-report "$(CRC7_REFERENCE_REPORT)",)

replay-linux-crc7-v1:
	$(PYTHON) -I -S -B tests/replay_linux_crc7_v1.py --report "$(CRC7_OUTPUT)/report.json"
