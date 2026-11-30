# SPDX-License-Identifier: GPL-2.0-only
SHELL := /bin/sh
HEPTA_COMPILER ?= hia-native-compiler
PYTHON ?= python3
COMPILER_SHA256 := 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54
OUT ?= build/timer-arm

.PHONY: test-timer-arm check-timer-arm-compiler

test-timer-arm: $(OUT)/timer_arm.so $(OUT)/timer_pop.so $(OUT)/timer_arm_mutant.so
	$(PYTHON) -E -s -B tests/test_timer_arm.py $(OUT)/timer_arm.so $(OUT)/timer_pop.so
	$(PYTHON) -E -s -B tests/test_timer_arm.py $(OUT)/timer_arm_mutant.so $(OUT)/timer_pop.so --expect-lost-generation

check-timer-arm-compiler:
	@compiler=$$(command -v "$(HEPTA_COMPILER)") || { echo 'Set HEPTA_COMPILER to the pinned compiler.' >&2; exit 1; }; \
	printf '%s  %s\n' '$(COMPILER_SHA256)' "$$compiler" | sha256sum -c -

$(OUT):
	mkdir -p "$@"

$(OUT)/timer_arm_mutant.hepta: src/timer_arm.hepta | $(OUT)
	sed 's/int.add.wrap(mgen,mone)/int.mul.wrap(mgen,mone)/' "$<" > "$@"
	! cmp -s "$<" "$@"

$(OUT)/timer_arm_mutant.o: $(OUT)/timer_arm_mutant.hepta | check-timer-arm-compiler
	@set -eu; temp=$$(mktemp "$(OUT)/.timer.XXXXXX"); trap 'rm -f "$$temp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$temp"; test -s "$$temp"; test -z "$$(nm -u "$$temp")"; mv "$$temp" "$@"

$(OUT)/%.o: src/%.hepta | $(OUT) check-timer-arm-compiler
	@set -eu; temp=$$(mktemp "$(OUT)/.timer.XXXXXX"); trap 'rm -f "$$temp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$temp"; test -s "$$temp"; test -z "$$(nm -u "$$temp")"; mv "$$temp" "$@"

$(OUT)/%.so: $(OUT)/%.o
	ld -shared -z noexecstack -o "$@" "$<"
	objcopy -O binary -j .text "$<" "$@.object-text"
	objcopy -O binary -j .text "$@" "$@.linked-text"
	cmp "$@.object-text" "$@.linked-text"
