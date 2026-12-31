# SPDX-License-Identifier: GPL-2.0-only
# Separate source, model and native memory-policy gates.
PYTHON ?= python3
BRK_POLICY_V1_PYTHON ?= $(PYTHON)
BRK_POLICY_V1_OUTPUT ?= build/disk-init-brk-policy-v1
BRK_POLICY_V1_CORE_COMPILER ?= $(HEPTA_COMPILER)
BRK_POLICY_V1_DISJOINT_COMPILER_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)

.PHONY: check-source-disk-init-brk-policy-v1 test-model-disk-init-brk-policy-v1 test-native-disk-init-brk-policy-v1

check-source-disk-init-brk-policy-v1:
	"$(BRK_POLICY_V1_PYTHON)" -I -S -B tools/author_disk_init_brk_policy_v1.py --check

test-model-disk-init-brk-policy-v1: check-source-disk-init-brk-policy-v1
	"$(BRK_POLICY_V1_PYTHON)" -I -S -B tests/test_disk_init_brk_policy_v1.py --model --output "$(BRK_POLICY_V1_OUTPUT)/model.json"

test-native-disk-init-brk-policy-v1: check-source-disk-init-brk-policy-v1
	$(if $(strip $(BRK_POLICY_V1_CORE_COMPILER)),,$(error Set BRK_POLICY_V1_CORE_COMPILER to the locked Core compiler))
	$(if $(strip $(BRK_POLICY_V1_DISJOINT_COMPILER_DIR)),,$(error Set BRK_POLICY_V1_DISJOINT_COMPILER_DIR to the qualified Disjoint compiler directory))
	"$(BRK_POLICY_V1_PYTHON)" -I -S -B tests/disk_init_brk_policy_v1_build_support.py \
	  --core-compiler "$(BRK_POLICY_V1_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(BRK_POLICY_V1_DISJOINT_COMPILER_DIR)" \
	  --output "$(BRK_POLICY_V1_OUTPUT)/build"
	"$(BRK_POLICY_V1_PYTHON)" -I -S -B tests/test_disk_init_brk_policy_v1.py \
	  --build-report "$(BRK_POLICY_V1_OUTPUT)/build/report.json" \
	  --output "$(BRK_POLICY_V1_OUTPUT)/host"
