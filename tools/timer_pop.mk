# SPDX-License-Identifier: GPL-2.0-only
# Standalone native component acceptance, no effect on full Linux obligations.
SHELL := /bin/sh
HEPTA_COMPILER ?= hia-native-compiler
PYTHON ?= python3
COMPILER_SHA256 := 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54
OUT ?= build/timer-pop

.PHONY: test-timer-pop check-time-compiler

test-timer-pop: $(OUT)/timer-pop.so $(OUT)/timer-pop-no-generation.so
	objcopy -O binary -j .text $(OUT)/timer-pop.o $(OUT)/object.text
	objcopy -O binary -j .text $(OUT)/timer-pop.so $(OUT)/shared.text
	cmp $(OUT)/object.text $(OUT)/shared.text
	$(PYTHON) -I -B tests/test_timer_pop.py $(OUT)/timer-pop.so
	$(PYTHON) -I -B tests/test_timer_pop.py $(OUT)/timer-pop-no-generation.so --expect-lost-generation

check-time-compiler:
	@compiler=$$(command -v "$(HEPTA_COMPILER)") || { echo 'Set HEPTA_COMPILER to the pinned compiler.' >&2; exit 1; }; \
	printf '%s  %s\n' '$(COMPILER_SHA256)' "$$compiler" | sha256sum -c -

$(OUT):
	mkdir -p "$@"

$(OUT)/timer-pop.o: src/timer_pop.hepta | $(OUT) check-time-compiler
	@set -eu; tmp=$$(mktemp "$(OUT)/.timer-pop.XXXXXX"); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	test -z "$$(nm -u "$$tmp")"; mv "$$tmp" "$@"

$(OUT)/timer-pop-no-generation.hepta: src/timer_pop.hepta | $(OUT)
	sed 's/int.add.wrap(pgen,pone)/int.mul.wrap(pgen,pone)/' "$<" > "$@"
	! cmp -s "$<" "$@"

$(OUT)/timer-pop-no-generation.o: $(OUT)/timer-pop-no-generation.hepta | check-time-compiler
	@set -eu; tmp=$$(mktemp "$(OUT)/.timer-pop.XXXXXX"); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	test -z "$$(nm -u "$$tmp")"; mv "$$tmp" "$@"

$(OUT)/%.so: $(OUT)/%.o
	ld -shared -z noexecstack -o "$@" "$<"
