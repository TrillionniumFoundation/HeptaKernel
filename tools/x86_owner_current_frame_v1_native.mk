# SPDX-License-Identifier: GPL-2.0-only
# Explicit owner-current-frame component build. All output directories are fresh.
PYTHON ?= python3
OWNER_FRAME_SOURCE ?= src/x86_native_owner_current_frame_v1.hepta
OWNER_FRAME_COMPILER_DIR ?= .toolchain/kernel-compiler
OWNER_FRAME_INPUT_OUTPUT ?= build/x86-owner-current-frame-v1/input
OWNER_FRAME_NATIVE_OUTPUT ?= build/x86-owner-current-frame-v1/native
OWNER_FRAME_INPUT_REPORT ?= $(OWNER_FRAME_INPUT_OUTPUT)/report.json
OWNER_FRAME_NATIVE_REPORT ?= $(OWNER_FRAME_NATIVE_OUTPUT)/report.json

.PHONY: check-owner-current-frame-admission admit-owner-current-frame native-owner-current-frame verify-owner-current-frame-input verify-owner-current-frame-native

check-owner-current-frame-admission:
	$(PYTHON) -I -S -B tests/test_x86_owner_current_frame_v1_admission.py

admit-owner-current-frame:
	$(PYTHON) -I -S -B tools/admit_x86_owner_current_frame_v1.py \
		--source "$(OWNER_FRAME_SOURCE)" --output "$(OWNER_FRAME_INPUT_OUTPUT)"

verify-owner-current-frame-input:
	$(PYTHON) -I -S -B tools/admit_x86_owner_current_frame_v1.py \
		--verify-report "$(OWNER_FRAME_INPUT_REPORT)"

native-owner-current-frame:
	$(PYTHON) -I -S -B tools/build_x86_owner_current_frame_v1.py \
		--input-report "$(OWNER_FRAME_INPUT_REPORT)" \
		--compiler-dir "$(OWNER_FRAME_COMPILER_DIR)" --output "$(OWNER_FRAME_NATIVE_OUTPUT)"

verify-owner-current-frame-native:
	$(PYTHON) -I -S -B tools/build_x86_owner_current_frame_v1.py \
		--verify-report "$(OWNER_FRAME_NATIVE_REPORT)"
