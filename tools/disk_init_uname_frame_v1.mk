# SPDX-License-Identifier: GPL-2.0-only
PYTHON ?= python3
UNAME_OWNED_OUTPUT ?= build/native-disk-init-uname-frame-v1
HIA_USER_VIEWS_COMPILER_DIR ?=

.PHONY: uname-owned-source-check uname-owned-native-build uname-owned-saved-replay
uname-owned-source-check:
	$(PYTHON) tools/author_disk_init_uname_frame_v1.py --check

uname-owned-native-build: uname-owned-source-check
	@test -n "$(HIA_USER_VIEWS_COMPILER_DIR)"
	$(PYTHON) tests/disk_init_uname_frame_v1_build.py --user-views-compiler-dir "$(HIA_USER_VIEWS_COMPILER_DIR)" --output "$(UNAME_OWNED_OUTPUT)"

uname-owned-saved-replay:
	$(PYTHON) tests/disk_init_uname_frame_v1_build.py --replay-report "$(UNAME_OWNED_OUTPUT)/report.json"
