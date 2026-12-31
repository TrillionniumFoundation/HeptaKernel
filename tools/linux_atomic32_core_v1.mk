# SPDX-License-Identifier: GPL-2.0-only
HIA_ATOMIC32_CORE_PYTHON ?= /usr/bin/python3
HIA_ATOMIC32_CORE_COMPILER_DIR ?=
HIA_ATOMIC32_CORE_QUALIFICATION_ROOT ?= $(CURDIR)
HIA_ATOMIC32_CORE_ROOT ?= $(abspath ../heptakernel-linux-atomic32-core-v1)
HIA_ATOMIC32_CORE_BUILD_OUTPUT ?= $(HIA_ATOMIC32_CORE_ROOT)/build
HIA_ATOMIC32_CORE_BUILD_REPORT ?= $(HIA_ATOMIC32_CORE_BUILD_OUTPUT)/report.json
HIA_ATOMIC32_CORE_LIBRARY ?= $(HIA_ATOMIC32_CORE_BUILD_OUTPUT)/linux-atomic32-core.so
HIA_ATOMIC32_CORE_NATIVE_OUTPUT ?= $(HIA_ATOMIC32_CORE_ROOT)/native

.PHONY: check-linux-atomic32-core-v1-source build-linux-atomic32-core-v1 native-linux-atomic32-core-v1

check-linux-atomic32-core-v1-source:
	$(HIA_ATOMIC32_CORE_PYTHON) -I -S -B tools/author_linux_atomic32_core_v1.py --check

build-linux-atomic32-core-v1:
	$(HIA_ATOMIC32_CORE_PYTHON) -I -S -B tools/build_linux_atomic32_core_v1.py \
	  --compiler-dir "$(HIA_ATOMIC32_CORE_COMPILER_DIR)" \
	  --qualification-root "$(HIA_ATOMIC32_CORE_QUALIFICATION_ROOT)" \
	  --output "$(HIA_ATOMIC32_CORE_BUILD_OUTPUT)"

native-linux-atomic32-core-v1:
	$(HIA_ATOMIC32_CORE_PYTHON) -I -S -B tests/test_linux_atomic32_core_v1.py \
	  --compiler-dir "$(HIA_ATOMIC32_CORE_COMPILER_DIR)" \
	  --build-report "$(HIA_ATOMIC32_CORE_BUILD_REPORT)" \
	  --library "$(HIA_ATOMIC32_CORE_LIBRARY)" \
	  --output "$(HIA_ATOMIC32_CORE_NATIVE_OUTPUT)"
