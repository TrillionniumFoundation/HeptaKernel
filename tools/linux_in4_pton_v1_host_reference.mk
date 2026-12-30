# Source-only original-C fixture check. No compiler or native rule.
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
PYTHON ?= /usr/bin/python3.14
IN4_PTON_REFERENCE_REPORT ?= $(ROOT)/../host-reference-preflight-r1/report.json

.PHONY: check-linux-in4-pton-v1-host-reference
check-linux-in4-pton-v1-host-reference:
	cd "$(ROOT)" && "$(PYTHON)" -I -S -B tools/check_linux_in4_pton_v1_host_reference.py --report "$(IN4_PTON_REFERENCE_REPORT)"
