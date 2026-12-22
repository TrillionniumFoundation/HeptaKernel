# SPDX-License-Identifier: GPL-2.0-only
# Correct original NONBLOCK result preservation in ordinary COMPLETE only.
PYTHON ?= python3
DT_CB_COMPLETE_TLS_V5_ROOT ?= build/default-task-callback-complete-tls-v5
DT_CB_COMPLETE_TLS_V5_AUTHORITY_REPORT ?=
DT_CB_COMPLETE_TLS_V5_NONBLOCK_REPORT ?=
DT_CB_COMPLETE_TLS_V5_NATIVE_REPORT ?= $(DT_CB_COMPLETE_TLS_V5_ROOT)/native/report.json
DT_CB_COMPLETE_TLS_V5_HOST_ROOT ?= $(DT_CB_COMPLETE_TLS_V5_ROOT)/host
DT_CB_COMPLETE_TLS_V5_HOST_REPORT ?= $(DT_CB_COMPLETE_TLS_V5_HOST_ROOT)/report.json
DT_CB_COMPLETE_TLS_V5_BOUNDARY_ROOT ?= $(DT_CB_COMPLETE_TLS_V5_ROOT)/nonblock-boundary
DT_CB_COMPLETE_TLS_V5_BOUNDARY_REPORT ?= $(DT_CB_COMPLETE_TLS_V5_BOUNDARY_ROOT)/report.json

dt_cb_complete_tls_v5_require = $(if $(strip $($(1))),,$(error Set $(1) to an explicit qualified report path))

.PHONY: check-default-task-callback-complete-tls-v5-source build-default-task-callback-complete-tls-v5-native test-default-task-callback-complete-tls-v5-host test-default-task-callback-complete-tls-v5-nonblock-boundary verify-default-task-callback-complete-tls-v5-saved default-task-callback-complete-tls-v5-all

check-default-task-callback-complete-tls-v5-source:
	$(PYTHON) -I -S -B tools/author_default_task_callback_complete_tls_v5.py --check
	$(PYTHON) -I -S -B -c 'import json,sys; sys.path.insert(0,"tests"); import default_task_callback_complete_tls_v5_cases as cases; rows=cases.cases(bytes(32)); assert len(rows)==2815; print(json.dumps(dict(status="PASS",source_model_cases=len(rows),native_calls=0,guest_executions=0),sort_keys=True))'

# Reuse the four complete qualified authority/transfer objects. Compiler recovery
# and the original NONBLOCK owner build are separate prerequisites.
build-default-task-callback-complete-tls-v5-native:
	$(call dt_cb_complete_tls_v5_require,DT_CB_COMPLETE_TLS_V5_AUTHORITY_REPORT)
	$(PYTHON) -I -S -B tests/default_task_callback_complete_tls_v5_build_support.py \
		--authority-native-report "$(DT_CB_COMPLETE_TLS_V5_AUTHORITY_REPORT)" \
		--output "$(DT_CB_COMPLETE_TLS_V5_ROOT)/native"

test-default-task-callback-complete-tls-v5-host:
	$(PYTHON) -I -S -B tests/test_default_task_callback_complete_tls_v5_host.py \
		--native-report "$(DT_CB_COMPLETE_TLS_V5_NATIVE_REPORT)" \
		--output "$(DT_CB_COMPLETE_TLS_V5_HOST_ROOT)"

# Execute the original begin/end owner and pass its actual u64 result into
# COMPLETE. Full bridge, process cleanup and TLS completion remain supplied.
test-default-task-callback-complete-tls-v5-nonblock-boundary:
	$(call dt_cb_complete_tls_v5_require,DT_CB_COMPLETE_TLS_V5_NONBLOCK_REPORT)
	$(PYTHON) -I -S -B tests/test_default_task_callback_nonblock_boundary_v5.py \
		--complete-native-report "$(DT_CB_COMPLETE_TLS_V5_NATIVE_REPORT)" \
		--nonblock-native-report "$(DT_CB_COMPLETE_TLS_V5_NONBLOCK_REPORT)" \
		--output "$(DT_CB_COMPLETE_TLS_V5_BOUNDARY_ROOT)"

# Both original saved verifiers retain all native/source/object prerequisites.
# They execute no new compiler, gate, subject or guest.
verify-default-task-callback-complete-tls-v5-saved:
	$(PYTHON) -I -S -B tests/test_default_task_callback_complete_tls_v5_host.py \
		--verify "$(DT_CB_COMPLETE_TLS_V5_HOST_REPORT)"
	$(PYTHON) -I -S -B tests/test_default_task_callback_nonblock_boundary_v5.py \
		--verify "$(DT_CB_COMPLETE_TLS_V5_BOUNDARY_REPORT)"

# Explicit recursion keeps dependent stages ordered even under make -j.
default-task-callback-complete-tls-v5-all:
	+$(MAKE) -f tools/default_task_callback_complete_tls_v5.mk check-default-task-callback-complete-tls-v5-source
	+$(MAKE) -f tools/default_task_callback_complete_tls_v5.mk build-default-task-callback-complete-tls-v5-native
	+$(MAKE) -f tools/default_task_callback_complete_tls_v5.mk test-default-task-callback-complete-tls-v5-host
	+$(MAKE) -f tools/default_task_callback_complete_tls_v5.mk test-default-task-callback-complete-tls-v5-nonblock-boundary
	+$(MAKE) -f tools/default_task_callback_complete_tls_v5.mk verify-default-task-callback-complete-tls-v5-saved
