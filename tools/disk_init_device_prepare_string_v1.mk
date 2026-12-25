# SPDX-License-Identifier: GPL-2.0-only
DEVICE_STRING_V1_CORE_COMPILER ?= $(HIA_PRIMITIVES_CORE_COMPILER)
DEVICE_STRING_V1_DISJOINT_DIR ?= $(HIA_PRIMITIVES_DISJOINT_DIR)
DEVICE_STRING_V1_OUTPUT ?= $(abspath build/device-prepare-string-v1)

.PHONY: test-disk-init-device-string-native verify-disk-init-device-string-native
test-disk-init-device-string-native:
	$(if $(strip $(DEVICE_STRING_V1_CORE_COMPILER)),,$(error Set DEVICE_STRING_V1_CORE_COMPILER))
	$(if $(strip $(DEVICE_STRING_V1_DISJOINT_DIR)),,$(error Set DEVICE_STRING_V1_DISJOINT_DIR))
	$(PYTHON) -I -S -B tests/test_disk_init_device_prepare_string_v1.py \
	  --core-compiler "$(DEVICE_STRING_V1_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(DEVICE_STRING_V1_DISJOINT_DIR)" \
	  --output "$(DEVICE_STRING_V1_OUTPUT)"

verify-disk-init-device-string-native:
	$(PYTHON) -I -S -B tests/test_disk_init_device_prepare_string_v1.py \
	  --verify-only "$(DEVICE_STRING_V1_OUTPUT)/report.json"
