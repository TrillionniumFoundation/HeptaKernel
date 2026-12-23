# Isolated source/model checks; no HIA compilation or native subject.
LINUX_TIME64_VALUES_ROOT ?= $(CURDIR)
LINUX_TIME64_VALUES_PYTHON ?= python3
LINUX_TIME64_VALUES_OUTPUT ?=

.PHONY: linux-time64-values-source linux-time64-values-models

linux-time64-values-source:
	@test -n "$(LINUX_TIME64_VALUES_OUTPUT)" || { echo "Set LINUX_TIME64_VALUES_OUTPUT to a fresh path outside the checkout" >&2; exit 2; }
	"$(LINUX_TIME64_VALUES_PYTHON)" -I -S -B "$(LINUX_TIME64_VALUES_ROOT)/tools/run_linux_time64_values_v1_checks.py" --root "$(LINUX_TIME64_VALUES_ROOT)" --mode source --output "$(LINUX_TIME64_VALUES_OUTPUT)"

linux-time64-values-models:
	@test -n "$(LINUX_TIME64_VALUES_OUTPUT)" || { echo "Set LINUX_TIME64_VALUES_OUTPUT to a fresh path outside the checkout" >&2; exit 2; }
	"$(LINUX_TIME64_VALUES_PYTHON)" -I -S -B "$(LINUX_TIME64_VALUES_ROOT)/tools/run_linux_time64_values_v1_checks.py" --root "$(LINUX_TIME64_VALUES_ROOT)" --mode models --output "$(LINUX_TIME64_VALUES_OUTPUT)"
