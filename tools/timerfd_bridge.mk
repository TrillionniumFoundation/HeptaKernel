# SPDX-License-Identifier: GPL-2.0-only
include tools/timer_irq_plan.mk

.PHONY: test-timerfd-bridge

test-timerfd-bridge: $(OUT)/timer_irq_plan.so $(OUT)/timer_arm.so $(OUT)/timer_cancel.so $(OUT)/timer_pop.so
	$(PYTHON) -E -s -B tests/test_timerfd_bridge.py $(OUT)/timer_arm.so $(OUT)/timer_cancel.so $(OUT)/timer_pop.so $(OUT)/timer_irq_plan.so
