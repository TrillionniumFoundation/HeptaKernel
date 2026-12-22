# SPDX-License-Identifier: GPL-2.0-only
# Additive ordinary syscall completion; no default runtime selection.
PYTHON ?= python3
DT_CB_TLS_V4_ROOT ?= build/default-task-callback-tls-v4
DT_CB_TLS_V4_AUTHORITY_REPORT ?= build/default-task-tls-authority-pit-v3/native/report.json
DT_CB_TLS_V4_NATIVE_REPORT ?= $(DT_CB_TLS_V4_ROOT)/native/report.json
DT_CB_TLS_V4_HOST_ROOT ?= $(DT_CB_TLS_V4_ROOT)/host
DT_CB_TLS_V4_HOST_REPORT ?= $(DT_CB_TLS_V4_HOST_ROOT)/report.json

.PHONY: check-default-task-callback-tls-v4-source build-default-task-callback-tls-v4-native test-default-task-callback-tls-v4-host verify-default-task-callback-tls-v4-saved default-task-callback-tls-v4-all

check-default-task-callback-tls-v4-source:
	$(PYTHON) -I -S -B tools/author_default_task_callback_tls_v4.py --check
	$(PYTHON) -I -S -B -c 'import json,sys; sys.path.insert(0,"tests"); import default_task_callback_tls_v4_cases as cases; rows=cases.cases(bytes(32)); assert len(rows)==4941; print(json.dumps(dict(status="PASS",cases=len(rows),native_calls=0,guest_executions=0),sort_keys=True))'

build-default-task-callback-tls-v4-native:
	$(PYTHON) -I -S -B tests/default_task_callback_tls_v4_build_support.py \
		--authority-native-report "$(DT_CB_TLS_V4_AUTHORITY_REPORT)" --output "$(DT_CB_TLS_V4_ROOT)/native"

test-default-task-callback-tls-v4-host:
	$(PYTHON) -I -S -B tests/test_default_task_callback_tls_v4_host.py \
		--native-report "$(DT_CB_TLS_V4_NATIVE_REPORT)" --output "$(DT_CB_TLS_V4_HOST_ROOT)"

# The host saved verifier also invokes the complete original native verifier.
verify-default-task-callback-tls-v4-saved:
	$(PYTHON) -I -S -B tests/test_default_task_callback_tls_v4_host.py --verify "$(DT_CB_TLS_V4_HOST_REPORT)"

# Keep dependent stages ordered even under make -j.
default-task-callback-tls-v4-all:
	+$(MAKE) -f tools/default_task_callback_tls_v4.mk check-default-task-callback-tls-v4-source
	+$(MAKE) -f tools/default_task_callback_tls_v4.mk build-default-task-callback-tls-v4-native
	+$(MAKE) -f tools/default_task_callback_tls_v4.mk test-default-task-callback-tls-v4-host
	+$(MAKE) -f tools/default_task_callback_tls_v4.mk verify-default-task-callback-tls-v4-saved
