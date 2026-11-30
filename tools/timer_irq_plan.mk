# SPDX-License-Identifier: GPL-2.0-only
include tools/timer_arm.mk

.PHONY: test-timer-irq-plan

test-timer-irq-plan: $(OUT)/timer_irq_plan.so $(OUT)/timer_arm.so $(OUT)/timer_cancel.so $(OUT)/timer_pop.so $(OUT)/timer_irq_plan_mutant.so
	$(PYTHON) -E -s -B tests/test_timer_irq_plan.py $(OUT)/timer_irq_plan.so $(OUT)/timer_arm.so $(OUT)/timer_cancel.so $(OUT)/timer_pop.so
	$(PYTHON) -E -s -B tests/test_timer_irq_plan.py $(OUT)/timer_irq_plan_mutant.so $(OUT)/timer_arm.so $(OUT)/timer_cancel.so $(OUT)/timer_pop.so --negative

$(OUT)/timer_irq_plan_mutant.hepta: src/timer_irq_plan.hepta | $(OUT)
	sed 's/compare.le(tbest,tnow)/compare.lt(tbest,tnow)/' "$<" > "$@"
	! cmp -s "$<" "$@"

$(OUT)/timer_irq_plan_mutant.o: $(OUT)/timer_irq_plan_mutant.hepta | check-timer-arm-compiler
	@set -eu; temp=$$(mktemp "$(OUT)/.timer.XXXXXX"); trap 'rm -f "$$temp"' EXIT HUP INT TERM; \
	"$(HEPTA_COMPILER)" < "$<" > "$$temp"; test -s "$$temp"; test -z "$$(nm -u "$$temp")"; mv "$$temp" "$@"
