# SPDX-License-Identifier: GPL-2.0-only
# Standalone native component acceptance, no effect on full Linux obligations.
SHELL := /bin/sh
HEPTA_COMPILER ?= hia-native-compiler
PYTHON ?= python3
COMPILER_SHA256 := 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54
OUT ?= build/timer-first

.PHONY: test-timer-first check-time-compiler

test-timer-first: $(OUT)/timer-first.so $(OUT)/timer-first-newest.so
	objcopy -O binary -j .text $(OUT)/timer-first.o $(OUT)/object.text
	objcopy -O binary -j .text $(OUT)/timer-first.so $(OUT)/shared.text
	cmp $(OUT)/object.text $(OUT)/shared.text
	$(PYTHON) -I -B tests/test_timer_first.py $(OUT)/timer-first.so
	$(PYTHON) -I -B tests/test_timer_first.py $(OUT)/timer-first-newest.so --expect-newest-tie

check-time-compiler:
	@compiler=$$(command -v "$(HEPTA_COMPILER)") || { echo 'Set HEPTA_COMPILER to the pinned compiler.' >&2; exit 1; }; \
	printf '%s  %s\n' '$(COMPILER_SHA256)' "$$compiler" | sha256sum -c -

$(OUT):
	mkdir -p "$@"

$(OUT)/timer-first.o: src/timer_first.hepta | $(OUT) check-time-compiler
	@set -eu; tmp=$$(mktemp "$(OUT)/.timer-first.XXXXXX"); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	test -z "$$(nm -u "$$tmp")"; mv "$$tmp" "$@"

$(OUT)/timer-first-newest.hepta: src/timer_first.hepta | $(OUT)
	sed 's/compare.lt(vcand,vbest)/compare.le(vcand,vbest)/' "$<" > "$@"
	! cmp -s "$<" "$@"

$(OUT)/timer-first-newest.o: $(OUT)/timer-first-newest.hepta | check-time-compiler
	@set -eu; tmp=$$(mktemp "$(OUT)/.timer-first.XXXXXX"); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	test -z "$$(nm -u "$$tmp")"; mv "$$tmp" "$@"

$(OUT)/%.so: $(OUT)/%.o
	ld -shared -z noexecstack -o "$@" "$<"
