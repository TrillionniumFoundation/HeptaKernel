# SPDX-License-Identifier: GPL-2.0-only
HIA_ATOMIC_BITOPS_PYTHON ?= /usr/bin/python3
HIA_ATOMIC_BITOPS_COMPILER_DIR ?=
HIA_ATOMIC_BITOPS_QUALIFICATION_ROOT ?= $(CURDIR)
HIA_ATOMIC_BITOPS_ROOT ?= $(abspath ../heptakernel-linux-atomic-bitops-v1)
HIA_ATOMIC_BITOPS_BUILD_OUTPUT ?= $(HIA_ATOMIC_BITOPS_ROOT)/build
HIA_ATOMIC_BITOPS_BUILD_REPORT ?= $(HIA_ATOMIC_BITOPS_BUILD_OUTPUT)/report.json
HIA_ATOMIC_BITOPS_LIBRARY ?= $(HIA_ATOMIC_BITOPS_BUILD_OUTPUT)/linux-atomic-bitops.so
HIA_ATOMIC_BITOPS_NATIVE_OUTPUT ?= $(HIA_ATOMIC_BITOPS_ROOT)/native

.PHONY: check-linux-atomic-bitops-v1-source build-linux-atomic-bitops-v1 native-linux-atomic-bitops-v1

check-linux-atomic-bitops-v1-source:
	$(HIA_ATOMIC_BITOPS_PYTHON) -I -S -B tools/author_linux_atomic_bitops_v1.py --check

build-linux-atomic-bitops-v1:
	$(HIA_ATOMIC_BITOPS_PYTHON) -I -S -B tools/build_linux_atomic_bitops_v1.py \
	  --compiler-dir "$(HIA_ATOMIC_BITOPS_COMPILER_DIR)" \
	  --qualification-root "$(HIA_ATOMIC_BITOPS_QUALIFICATION_ROOT)" \
	  --output "$(HIA_ATOMIC_BITOPS_BUILD_OUTPUT)"

native-linux-atomic-bitops-v1:
	$(HIA_ATOMIC_BITOPS_PYTHON) -I -S -B tests/test_linux_atomic_bitops_v1.py \
	  --build-report "$(HIA_ATOMIC_BITOPS_BUILD_REPORT)" \
	  --library "$(HIA_ATOMIC_BITOPS_LIBRARY)" \
	  --output "$(HIA_ATOMIC_BITOPS_NATIVE_OUTPUT)"
