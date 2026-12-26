# SPDX-License-Identifier: GPL-2.0-only
# Opt-in sequential CPL0 lifecycle evidence. No default build target changes.
HIA_OWNER_LIFECYCLE_PYTHON ?= python3
HIA_OWNER_LIFECYCLE_REPOSITORY ?= $(CURDIR)
HIA_OWNER_LIFECYCLE_SUPPORT_ROOT ?= $(HIA_OWNER_LIFECYCLE_REPOSITORY)
HIA_OWNER_LIFECYCLE_NATIVE_REPORT ?=
HIA_OWNER_LIFECYCLE_QEMU_REPORT ?=
HIA_OWNER_LIFECYCLE_OUTPUT ?= build/owner-lifecycle-native
HIA_OWNER_LIFECYCLE_REPORT ?= $(HIA_OWNER_LIFECYCLE_OUTPUT)/report.json
HIA_OWNER_LIFECYCLE_CONTROLS_OUTPUT ?= build/owner-lifecycle-saved-controls

.PHONY: owner-lifecycle-native owner-lifecycle-verify owner-lifecycle-saved-controls

owner-lifecycle-native:
	test -n "$(HIA_OWNER_LIFECYCLE_NATIVE_REPORT)"
	test -n "$(HIA_OWNER_LIFECYCLE_QEMU_REPORT)"
	$(HIA_OWNER_LIFECYCLE_PYTHON) tests/test_x86_owner_lifecycle_qemu.py \
		--repository "$(HIA_OWNER_LIFECYCLE_REPOSITORY)" \
		--support-root "$(HIA_OWNER_LIFECYCLE_SUPPORT_ROOT)" \
		--native-report "$(HIA_OWNER_LIFECYCLE_NATIVE_REPORT)" \
		--qemu-report "$(HIA_OWNER_LIFECYCLE_QEMU_REPORT)" \
		--output "$(HIA_OWNER_LIFECYCLE_OUTPUT)"

owner-lifecycle-verify:
	$(HIA_OWNER_LIFECYCLE_PYTHON) tests/test_x86_owner_lifecycle_qemu.py \
		--repository "$(HIA_OWNER_LIFECYCLE_REPOSITORY)" \
		--support-root "$(HIA_OWNER_LIFECYCLE_SUPPORT_ROOT)" \
		--verify "$(HIA_OWNER_LIFECYCLE_REPORT)"

owner-lifecycle-saved-controls:
	$(HIA_OWNER_LIFECYCLE_PYTHON) tests/test_x86_owner_lifecycle_saved_controls.py \
		--repository "$(HIA_OWNER_LIFECYCLE_REPOSITORY)" \
		--support-root "$(HIA_OWNER_LIFECYCLE_SUPPORT_ROOT)" \
		--report "$(HIA_OWNER_LIFECYCLE_REPORT)" \
		--output "$(HIA_OWNER_LIFECYCLE_CONTROLS_OUTPUT)"

