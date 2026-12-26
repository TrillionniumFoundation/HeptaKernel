# SPDX-License-Identifier: GPL-2.0-only
# Explicit owner-current-frame component build. All output directories are fresh.
PYTHON ?= python3
OWNER_FRAME_SOURCE ?= src/x86_native_owner_current_frame_v1.hepta
OWNER_FRAME_COMPILER_DIR ?= .toolchain/kernel-compiler
OWNER_FRAME_INPUT_OUTPUT ?= build/x86-owner-current-frame-v1/input
OWNER_FRAME_NATIVE_OUTPUT ?= build/x86-owner-current-frame-v1/native
OWNER_FRAME_INPUT_REPORT ?= $(OWNER_FRAME_INPUT_OUTPUT)/report.json
OWNER_FRAME_NATIVE_REPORT ?= $(OWNER_FRAME_NATIVE_OUTPUT)/report.json
OWNER_FRAME_HOST_PYTHON ?= /usr/bin/python3
OWNER_FRAME_MATH_REPORT ?= validation/x86-native-owner-current-frame-v1/checkpoint-253/objects/2b72a95837f888cfe8b09806717c88b7bc6e9620.json
OWNER_FRAME_CASE_OUTPUT ?= build/x86-owner-current-frame-v1/host-cases
OWNER_FRAME_CASE_REPORT ?= $(OWNER_FRAME_CASE_OUTPUT)/report.json

.PHONY: check-owner-current-frame-admission admit-owner-current-frame native-owner-current-frame verify-owner-current-frame-input verify-owner-current-frame-native
.PHONY: native-owner-current-frame-cases verify-owner-current-frame-cases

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

native-owner-current-frame-cases:
	$(OWNER_FRAME_HOST_PYTHON) -I -S -B tests/x86_owner_current_frame_v1_native_cases.py \
		--root . --native-report "$(OWNER_FRAME_NATIVE_REPORT)" \
		--mathematical-report "$(OWNER_FRAME_MATH_REPORT)" --output "$(OWNER_FRAME_CASE_OUTPUT)"
	$(PYTHON) -I -S -B -c 'import json,sys; r=json.load(open(sys.argv[1])); s=r["summary"]; assert r["status"]=="PASS" and (s["actual_host_invocations"],s["host_excluded_cases"],s["actual_return_one"],s["actual_return_zero"] )==(438,0,64,374)' "$(OWNER_FRAME_CASE_REPORT)"

verify-owner-current-frame-cases:
	$(OWNER_FRAME_HOST_PYTHON) -I -S -B tests/x86_owner_current_frame_v1_native_cases.py \
		--root . --verify-report "$(OWNER_FRAME_CASE_REPORT)"
	$(PYTHON) -I -S -B -c 'import json,sys; r=json.load(open(sys.argv[1])); s=r["summary"]; assert r["status"]=="PASS" and (s["actual_host_invocations"],s["host_excluded_cases"],s["actual_return_one"],s["actual_return_zero"] )==(438,0,64,374)' "$(OWNER_FRAME_CASE_REPORT)"
