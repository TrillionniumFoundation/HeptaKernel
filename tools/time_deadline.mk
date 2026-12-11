# SPDX-License-Identifier: GPL-2.0-only
# Standalone native component acceptance, no effect on full Linux obligations.
SHELL := /bin/sh
HEPTA_COMPILER ?= hia-native-compiler
PYTHON ?= python3
COMPILER_SHA256 := 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54
OUT ?= build/time-deadline

.PHONY: test-time-deadline check-time-compiler

test-time-deadline: $(OUT)/time-deadline.so $(OUT)/time-deadline-early.so
	objcopy -O binary -j .text $(OUT)/time-deadline.o $(OUT)/object.text
	objcopy -O binary -j .text $(OUT)/time-deadline.so $(OUT)/shared.text
	cmp $(OUT)/object.text $(OUT)/shared.text
	$(PYTHON) -I -B tests/test_time_deadline.py $(OUT)/time-deadline.so
	$(PYTHON) -I -B tests/test_time_deadline.py $(OUT)/time-deadline-early.so --expect-unsafe

check-time-compiler:
	@compiler=$$(command -v "$(HEPTA_COMPILER)") || { echo 'Set HEPTA_COMPILER to the pinned compiler.' >&2; exit 1; }; \
	printf '%s  %s\n' '$(COMPILER_SHA256)' "$$compiler" | sha256sum -c -

$(OUT):
	mkdir -p "$@"

$(OUT)/time-deadline.o: src/time_deadline.hepta | $(OUT) check-time-compiler
	@set -eu; tmp=$$(mktemp "$(OUT)/.time-deadline.XXXXXX"); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	test -z "$$(nm -u "$$tmp")"; mv "$$tmp" "$@"

$(OUT)/time-deadline-early.hepta: src/time_deadline.hepta | $(OUT)
	sed 's/"value":9223372036}/"value":9223372035}/' "$<" > "$@"
	! cmp -s "$<" "$@"

$(OUT)/time-deadline-early.o: $(OUT)/time-deadline-early.hepta | check-time-compiler
	@set -eu; tmp=$$(mktemp "$(OUT)/.time-deadline.XXXXXX"); trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$tmp"; test -s "$$tmp"; \
	test -z "$$(nm -u "$$tmp")"; mv "$$tmp" "$@"

$(OUT)/%.so: $(OUT)/%.o
	ld -shared -z noexecstack -o "$@" "$<"
