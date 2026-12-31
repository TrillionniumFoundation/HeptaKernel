# SPDX-License-Identifier: GPL-2.0-only
# Independent targets; native consumes an existing qualified build.
HIA_ATOMIC64_DERIVED_PYTHON ?= python3
HIA_ATOMIC64_DERIVED_COMPILER_DIR ?= .toolchain/hia-kernel
HIA_ATOMIC64_DERIVED_QUALIFICATION_ROOT ?= .
HIA_ATOMIC64_DERIVED_BUILD_OUTPUT ?= /tmp/heptakernel-linux-atomic64-derived-build
HIA_ATOMIC64_DERIVED_BUILD_REPORT ?= $(HIA_ATOMIC64_DERIVED_BUILD_OUTPUT)/report.json
HIA_ATOMIC64_DERIVED_LIBRARY ?= $(HIA_ATOMIC64_DERIVED_BUILD_OUTPUT)/linux-atomic64-derived.so
HIA_ATOMIC64_DERIVED_NATIVE_OUTPUT ?= /tmp/heptakernel-linux-atomic64-derived-native

.PHONY: check-linux-atomic64-derived-source-v1 build-linux-atomic64-derived-v1 native-linux-atomic64-derived-v1
.DEFAULT_GOAL := check-linux-atomic64-derived-source-v1

check-linux-atomic64-derived-source-v1:
	$(HIA_ATOMIC64_DERIVED_PYTHON) tools/author_linux_atomic64_derived_v1.py --check
	$(HIA_ATOMIC64_DERIVED_PYTHON) tests/test_linux_atomic64_derived_v1.py --source-check

build-linux-atomic64-derived-v1:
	$(HIA_ATOMIC64_DERIVED_PYTHON) tools/build_linux_atomic64_derived_v1.py --compiler-dir "$(HIA_ATOMIC64_DERIVED_COMPILER_DIR)" --qualification-root "$(HIA_ATOMIC64_DERIVED_QUALIFICATION_ROOT)" --output "$(HIA_ATOMIC64_DERIVED_BUILD_OUTPUT)"

native-linux-atomic64-derived-v1:
	$(HIA_ATOMIC64_DERIVED_PYTHON) tests/test_linux_atomic64_derived_v1.py --build-report "$(HIA_ATOMIC64_DERIVED_BUILD_REPORT)" --library "$(HIA_ATOMIC64_DERIVED_LIBRARY)" --output "$(HIA_ATOMIC64_DERIVED_NATIVE_OUTPUT)"
