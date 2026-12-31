# SPDX-License-Identifier: GPL-2.0-only
USER_ENTRY_PYTHON ?= /usr/bin/python3
USER_ENTRY_BASELINE ?=
USER_ENTRY_COMPONENT ?=
USER_ENTRY_OUTPUT ?= $(abspath ../heptakernel-user-entry-runtime105)
USER_ENTRY_QEMU ?=
USER_ENTRY_QEMU_BINARY ?=
USER_ENTRY_GUEST_OUTPUT ?= $(abspath ../heptakernel-user-entry-runtime105-guests)

.PHONY: build-user-entry-runtime105 verify-user-entry-runtime105 check-user-entry-boot-source
.PHONY: check-user-entry-guest-sources qualify-user-entry-runtime105

check-user-entry-boot-source:
	$(USER_ENTRY_PYTHON) -I -S -B tools/author_disk_init_user_entry_boot_v1.py --check

build-user-entry-runtime105: check-user-entry-boot-source
	$(USER_ENTRY_PYTHON) -I -S -B tools/build_disk_init_user_entry_runtime_v1.py \
	  --baseline-report "$(USER_ENTRY_BASELINE)" --component-report "$(USER_ENTRY_COMPONENT)" \
	  --output "$(USER_ENTRY_OUTPUT)"

verify-user-entry-runtime105:
	$(USER_ENTRY_PYTHON) -I -S -B tools/build_disk_init_user_entry_runtime_v1.py \
	  --verify-only "$(USER_ENTRY_OUTPUT)/report.json"

check-user-entry-guest-sources:
	$(USER_ENTRY_PYTHON) -I -S -B tools/run_disk_init_user_entry_runtime_v1.py --check-sources

qualify-user-entry-runtime105: check-user-entry-guest-sources
	$(USER_ENTRY_PYTHON) -I -S -B tools/run_disk_init_user_entry_runtime_v1.py \
	  --build-report "$(USER_ENTRY_OUTPUT)/report.json" --qemu "$(USER_ENTRY_QEMU)" \
	  --qemu-binary "$(USER_ENTRY_QEMU_BINARY)" --suite all --output "$(USER_ENTRY_GUEST_OUTPUT)"
