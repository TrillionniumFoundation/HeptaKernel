# SPDX-License-Identifier: GPL-2.0-only
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
CRC32_NATIVE_BUILD_REPORT ?=
CRC32_REFERENCE_REPORT ?=
CRC32_OUTPUT ?= $(abspath ../native-linux-crc32-v1)

.PHONY: check-linux-crc32-v1 native-linux-crc32-v1 replay-linux-crc32-v1

check-linux-crc32-v1:
	$(PYTHON) -I -S -B tools/author_linux_crc32_v1.py

native-linux-crc32-v1:
	$(PYTHON) -I -S -B tests/test_linux_crc32_v1_native.py --output "$(CRC32_OUTPUT)" $(if $(strip $(CRC32_NATIVE_BUILD_REPORT)),--native-build-report "$(CRC32_NATIVE_BUILD_REPORT)",--core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)") $(if $(strip $(CRC32_REFERENCE_REPORT)),--reference-report "$(CRC32_REFERENCE_REPORT)",)

replay-linux-crc32-v1:
	$(PYTHON) -I -S -B tests/replay_linux_crc32_v1.py --report "$(CRC32_OUTPUT)/report.json"
