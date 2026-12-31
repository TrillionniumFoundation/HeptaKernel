# Ordinary admission-before-planning brk component.
PYTHON ?= python3
HEPTA_COMPILER ?=
HEPTA_LINK_DISJOINT_COMPILER_DIR ?=
BRK_PREPARE_MODEL_OUTPUT ?= build/brk-prepare-model-v1
BRK_PREPARE_NATIVE_OUTPUT ?= build/brk-prepare-native-v1
BRK_PREPARE_REPLAY_OUTPUT ?= build/brk-prepare-replay-v1
BRK_PREPARE_REPLAY_REPORT ?= $(BRK_PREPARE_NATIVE_OUTPUT)/report.json

.PHONY: check-brk-prepare-v1-source test-brk-prepare-v1-model test-native-brk-prepare-v1 replay-native-brk-prepare-v1
check-brk-prepare-v1-source:
	$(PYTHON) -B tools/author_disk_init_brk_prepare_v1.py --check

test-brk-prepare-v1-model: check-brk-prepare-v1-source
	$(PYTHON) -B tests/test_disk_init_brk_prepare_v1.py --model-only --output "$(BRK_PREPARE_MODEL_OUTPUT)"

test-native-brk-prepare-v1: check-brk-prepare-v1-source
	$(PYTHON) -B tests/test_disk_init_brk_prepare_v1.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(BRK_PREPARE_NATIVE_OUTPUT)"

replay-native-brk-prepare-v1:
	$(PYTHON) -B tests/test_disk_init_brk_prepare_v1.py \
	  --replay-report "$(BRK_PREPARE_REPLAY_REPORT)" --output "$(BRK_PREPARE_REPLAY_OUTPUT)"
