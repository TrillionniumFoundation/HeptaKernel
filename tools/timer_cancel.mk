# SPDX-License-Identifier: GPL-2.0-only
include tools/timer_arm.mk

.PHONY: test-timer-cancel

test-timer-cancel: $(OUT)/timer_cancel.so $(OUT)/timer_arm.so $(OUT)/timer_pop.so $(OUT)/timer_cancel_mutant.so
	$(PYTHON) -E -s -B tests/test_timer_cancel.py $(OUT)/timer_cancel.so $(OUT)/timer_arm.so $(OUT)/timer_pop.so
	$(PYTHON) -E -s -B tests/test_timer_cancel.py $(OUT)/timer_cancel_mutant.so $(OUT)/timer_arm.so $(OUT)/timer_pop.so --negative

$(OUT)/timer_cancel_mutant.hepta: src/timer_cancel.hepta | $(OUT)
	sed 's/choose:bool = bool.and(first,exact)/choose:bool = bool.or(exact,exact)/' "$<" > "$@"
	! cmp -s "$<" "$@"

$(OUT)/timer_cancel_mutant.o: $(OUT)/timer_cancel_mutant.hepta | check-timer-arm-compiler
	@set -eu; temp=$$(mktemp "$(OUT)/.timer.XXXXXX"); trap 'rm -f "$$temp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$temp"; test -s "$$temp"; test -z "$$(nm -u "$$temp")"; mv "$$temp" "$@"
