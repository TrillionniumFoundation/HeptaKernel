# SPDX-License-Identifier: GPL-2.0-only
PYTHON ?= python3
HIA_CORE_COMPILER ?=
HIA_DISJOINT_COMPILER_DIR ?=
CCITT_NATIVE_BUILD_REPORT ?=
CCITT_REFERENCE_REPORT ?=
CCITT_NATIVE_OUTPUT ?= $(abspath ../native-linux-crc-ccitt-itu-v1)

.PHONY: native-linux-crc-ccitt-itu-v1 replay-linux-crc-ccitt-itu-v1

native-linux-crc-ccitt-itu-v1:
	$(PYTHON) -I -S -B tests/test_linux_crc_ccitt_itu_v1_native.py --output "$(CCITT_NATIVE_OUTPUT)" $(if $(strip $(CCITT_NATIVE_BUILD_REPORT)),--native-build-report "$(CCITT_NATIVE_BUILD_REPORT)",--core-compiler "$(HIA_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_DISJOINT_COMPILER_DIR)") $(if $(strip $(CCITT_REFERENCE_REPORT)),--reference-report "$(CCITT_REFERENCE_REPORT)",)

replay-linux-crc-ccitt-itu-v1:
	$(PYTHON) -I -S -B tests/replay_linux_crc_ccitt_itu_v1.py --report "$(CCITT_NATIVE_OUTPUT)/report.json"
