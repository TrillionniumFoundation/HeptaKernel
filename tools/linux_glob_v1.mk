# SPDX-License-Identifier: GPL-2.0-or-later
# Source-only entry points; run only after source review.
PYTHON ?= python3
GLOB_AUTHOR_REPORT ?= build/linux-glob-v1-author.json
GLOB_SOURCE_OUTPUT ?= build/linux-glob-v1-source

.PHONY: check-source-linux-glob-v1 source-linux-glob-v1
check-source-linux-glob-v1:
	$(PYTHON) -I -S -B tools/author_linux_glob_v1.py --check --report "$(GLOB_AUTHOR_REPORT)"

source-linux-glob-v1:
	$(PYTHON) -I -S -B tests/linux_glob_v1_source_eval.py --output "$(GLOB_SOURCE_OUTPUT)"
