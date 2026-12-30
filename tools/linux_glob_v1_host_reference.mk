# SPDX-License-Identifier: GPL-2.0-or-later
# Pure source binding only; no compiler or target is invoked.
PYTHON ?= python3
GLOB_REFERENCE_REPORT ?= build/linux-glob-v1-C-source-preflight.json

.PHONY: check-linux-glob-v1-host-reference
check-linux-glob-v1-host-reference:
	$(PYTHON) -I -S -B tools/check_linux_glob_v1_host_reference.py --report "$(GLOB_REFERENCE_REPORT)"
