# Opt-in fixed-BSP owner/current-frame IRQ qualification. No default kernel switch.
PYTHON ?= python3
OWNER_CURRENT_FRAME_REPORT ?= build/x86-owner-current-frame-v1/native/report.json
OWNER_CURRENT_FRAME_RF_COMPILER_DIR ?= .toolchain/kernel-rf-compiler
OWNER_CURRENT_FRAME_QEMU_REPORT ?=
OWNER_CURRENT_FRAME_GUEST_OUTPUT ?= build/x86-owner-current-frame-rf-guest
OWNER_CURRENT_FRAME_CONTROLS_OUTPUT ?= build/x86-owner-current-frame-rf-guest-controls

.PHONY: test-x86-owner-current-frame-guest-reader test-x86-owner-current-frame-rf-guest verify-x86-owner-current-frame-rf-guest test-x86-owner-current-frame-real-evidence-controls
test-x86-owner-current-frame-guest-reader:
	$(PYTHON) -B tests/test_x86_owner_current_frame_guest_evidence.py

test-x86-owner-current-frame-rf-guest:
	test -n "$(OWNER_CURRENT_FRAME_QEMU_REPORT)"
	$(PYTHON) -I -S -B tests/test_x86_owner_current_frame_qemu.py --owner-report "$(OWNER_CURRENT_FRAME_REPORT)" --rf-compiler-dir "$(OWNER_CURRENT_FRAME_RF_COMPILER_DIR)" --qemu-report "$(OWNER_CURRENT_FRAME_QEMU_REPORT)" --output "$(OWNER_CURRENT_FRAME_GUEST_OUTPUT)"

verify-x86-owner-current-frame-rf-guest:
	$(PYTHON) -I -S -B tests/test_x86_owner_current_frame_qemu.py --verify-report "$(OWNER_CURRENT_FRAME_GUEST_OUTPUT)/report.json"

test-x86-owner-current-frame-real-evidence-controls:
	$(PYTHON) -I -S -B tests/x86_owner_current_frame_guest_controls.py --repository-root . --campaign "$(OWNER_CURRENT_FRAME_GUEST_OUTPUT)/report.json" --output "$(OWNER_CURRENT_FRAME_CONTROLS_OUTPUT)"
