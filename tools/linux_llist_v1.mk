# SPDX-License-Identifier: GPL-2.0-only
HIA_LLIST_PYTHON ?= /usr/bin/python3
HIA_LLIST_COMPILER_DIR ?=
HIA_LLIST_QUALIFICATION_ROOT ?= $(CURDIR)
HIA_LLIST_ROOT ?= $(abspath ../heptakernel-linux-llist-v1)
HIA_LLIST_BUILD_OUTPUT ?= $(HIA_LLIST_ROOT)/build
HIA_LLIST_BUILD_REPORT ?= $(HIA_LLIST_BUILD_OUTPUT)/report.json
HIA_LLIST_LIBRARY ?= $(HIA_LLIST_BUILD_OUTPUT)/linux-llist.so
HIA_LLIST_NATIVE_OUTPUT ?= $(HIA_LLIST_ROOT)/native

.PHONY: check-linux-llist-v1-source build-linux-llist-v1 native-linux-llist-v1

check-linux-llist-v1-source:
	$(HIA_LLIST_PYTHON) -I -S -B tools/author_linux_llist_v1.py --check

build-linux-llist-v1:
	$(HIA_LLIST_PYTHON) -I -S -B tools/build_linux_llist_v1.py \
	  --compiler-dir "$(HIA_LLIST_COMPILER_DIR)" \
	  --qualification-root "$(HIA_LLIST_QUALIFICATION_ROOT)" \
	  --output "$(HIA_LLIST_BUILD_OUTPUT)"

native-linux-llist-v1:
	$(HIA_LLIST_PYTHON) -I -S -B tests/test_linux_llist_v1.py \
	  --build-report "$(HIA_LLIST_BUILD_REPORT)" \
	  --library "$(HIA_LLIST_LIBRARY)" \
	  --output "$(HIA_LLIST_NATIVE_OUTPUT)"
