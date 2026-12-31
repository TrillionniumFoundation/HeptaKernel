# SPDX-License-Identifier: GPL-2.0-only
# Invoke from the repository root with make -f tools/linux_atomic64_unless_v1.mk.
HIA_ATOMIC64_UNLESS_PYTHON ?= python3
HIA_ATOMIC64_UNLESS_COMPILER_DIR ?=
HIA_ATOMIC64_UNLESS_SOURCE_OUTPUT ?=
HIA_ATOMIC64_UNLESS_NATIVE_OUTPUT ?=

.PHONY: check-linux-atomic64-unless-v1 native-linux-atomic64-unless-v1

check-linux-atomic64-unless-v1:
	$(if $(strip $(HIA_ATOMIC64_UNLESS_SOURCE_OUTPUT)),,$(error Set HIA_ATOMIC64_UNLESS_SOURCE_OUTPUT to a fresh output directory))
	"$(HIA_ATOMIC64_UNLESS_PYTHON)" -I -S -B tests/test_linux_atomic64_unless_v1.py --source-only --output "$(HIA_ATOMIC64_UNLESS_SOURCE_OUTPUT)"

native-linux-atomic64-unless-v1:
	$(if $(strip $(HIA_ATOMIC64_UNLESS_COMPILER_DIR)),,$(error Set HIA_ATOMIC64_UNLESS_COMPILER_DIR to the qualified kernel compiler directory))
	$(if $(strip $(HIA_ATOMIC64_UNLESS_NATIVE_OUTPUT)),,$(error Set HIA_ATOMIC64_UNLESS_NATIVE_OUTPUT to a fresh output directory))
	"$(HIA_ATOMIC64_UNLESS_PYTHON)" -I -S -B tools/build_linux_atomic64_unless_v1.py --compiler-dir "$(HIA_ATOMIC64_UNLESS_COMPILER_DIR)" --output "$(HIA_ATOMIC64_UNLESS_NATIVE_OUTPUT)/build"
	"$(HIA_ATOMIC64_UNLESS_PYTHON)" -I -S -B tests/test_linux_atomic64_unless_v1.py --library "$(HIA_ATOMIC64_UNLESS_NATIVE_OUTPUT)/build/linux-atomic64-unless.so" --output "$(HIA_ATOMIC64_UNLESS_NATIVE_OUTPUT)/native"
