# Pure source checks: no compiler or target rule.
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
PYTHON ?= /usr/bin/python3.14
STRING_TOKEN_REFERENCE_REPORT ?= $(ROOT)/../host-reference-preflight-r1/report.json
STRING_TOKEN_REFERENCE_MODEL_REPORT ?= $(ROOT)/../host-reference-preflight-r1/admission-model-report.json

.PHONY: check-linux-string-token-v1-host-reference check-linux-string-token-v1-host-admission

check-linux-string-token-v1-host-reference:
	cd "$(ROOT)" && "$(PYTHON)" -I -S -B tools/check_linux_string_token_v1_host_reference.py --report "$(STRING_TOKEN_REFERENCE_REPORT)"

check-linux-string-token-v1-host-admission:
	cd "$(ROOT)" && "$(PYTHON)" -I -S -B tests/check_linux_string_token_v1_host_source.py --report "$(STRING_TOKEN_REFERENCE_MODEL_REPORT)"
