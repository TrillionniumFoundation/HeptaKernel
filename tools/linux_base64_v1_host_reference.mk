# SPDX-License-Identifier: GPL-2.0-or-later
# Source identities and include-graph checks only; this target performs no compilation.
PYTHON ?= python3
BASE64_REFERENCE_REPORT ?= /tmp/heptakernel-base64-host-reference-source-check.json

.PHONY: check-native-linux-base64-v1-host-reference
check-native-linux-base64-v1-host-reference:
	$(PYTHON) -B tools/check_linux_base64_v1_host_reference.py --report "$(BASE64_REFERENCE_REPORT)"
