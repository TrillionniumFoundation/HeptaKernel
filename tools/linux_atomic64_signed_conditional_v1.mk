.PHONY: check-linux-atomic64-signed-conditional-v1 native-linux-atomic64-signed-conditional-v1

HIA_ATOMIC64_SIGNED_SOURCE_OUTPUT ?= /tmp/heptakernel-atomic64-signed-source
HIA_ATOMIC64_SIGNED_NATIVE_OUTPUT ?= /tmp/heptakernel-atomic64-signed-native
HIA_ATOMIC64_SIGNED_COMPILER_DIR ?=

check-linux-atomic64-signed-conditional-v1:
	python3 -I -S -B tests/test_linux_atomic64_signed_conditional_v1.py --source-only --output "$(HIA_ATOMIC64_SIGNED_SOURCE_OUTPUT)"

native-linux-atomic64-signed-conditional-v1:
	python3 -I -S -B tools/build_linux_atomic64_signed_conditional_v1.py --compiler-dir "$(HIA_ATOMIC64_SIGNED_COMPILER_DIR)" --output "$(HIA_ATOMIC64_SIGNED_NATIVE_OUTPUT)/build"
	python3 -I -S -B tests/test_linux_atomic64_signed_conditional_v1.py --library "$(HIA_ATOMIC64_SIGNED_NATIVE_OUTPUT)/build/linux-atomic64-signed-conditional.so" --output "$(HIA_ATOMIC64_SIGNED_NATIVE_OUTPUT)/native"
