# SPDX-License-Identifier: GPL-2.0-only
# Captured TLS routing with complete original providers and actual ordinary boundaries.
PYTHON ?= python3
DT_CB_ROUTE_TLS_V6_ROOT ?= build/default-task-callback-route-tls-v6
DT_CB_ROUTE_TLS_V6_AUTHORITY_REPORT ?=
DT_CB_ROUTE_TLS_V6_NONBLOCK_REPORT ?=
DT_CB_ROUTE_TLS_V6_NATIVE_REPORT ?= $(DT_CB_ROUTE_TLS_V6_ROOT)/native/report.json
DT_CB_ROUTE_TLS_V6_HOST_ROOT ?= $(DT_CB_ROUTE_TLS_V6_ROOT)/host
DT_CB_ROUTE_TLS_V6_HOST_REPORT ?= $(DT_CB_ROUTE_TLS_V6_HOST_ROOT)/report.json
DT_CB_ROUTE_TLS_V6_BOUNDARY_ROOT ?= $(DT_CB_ROUTE_TLS_V6_ROOT)/route-boundary
DT_CB_ROUTE_TLS_V6_BOUNDARY_REPORT ?= $(DT_CB_ROUTE_TLS_V6_BOUNDARY_ROOT)/report.json
DT_CB_ROUTE_TLS_V6_SAVED_RECEIPT ?= $(DT_CB_ROUTE_TLS_V6_ROOT)/saved-verification.json

dt_cb_route_tls_v6_require = $(if $(strip $($(1))),,$(error Set $(1) to an explicit qualified report path))

.PHONY: check-default-task-callback-route-tls-v6-source build-default-task-callback-route-tls-v6-native test-default-task-callback-route-tls-v6-host test-default-task-callback-route-tls-v6-boundary verify-default-task-callback-route-tls-v6-saved default-task-callback-route-tls-v6-all

check-default-task-callback-route-tls-v6-source:
	$(PYTHON) -I -S -B tools/author_default_task_callback_route_tls_v6.py --check
	$(PYTHON) -I -S -B -c 'import json,sys; sys.path.insert(0,"tests"); import default_task_callback_route_tls_v6_cases as cases; rows=cases.cases(bytes(32)); assert len(rows)==5626; print(json.dumps(dict(status="PASS",source_model_cases=len(rows),native_calls=0,guest_executions=0),sort_keys=True))'

# Reuse the four complete qualified authority/transfer objects. Compiler recovery
# and the original NONBLOCK owner build are separate prerequisites. The new
# build also compiles the unchanged, closed ordinary TLS admission object.
build-default-task-callback-route-tls-v6-native:
	$(call dt_cb_route_tls_v6_require,DT_CB_ROUTE_TLS_V6_AUTHORITY_REPORT)
	$(PYTHON) -I -S -B tests/default_task_callback_route_tls_v6_build_support.py \
		--authority-native-report "$(DT_CB_ROUTE_TLS_V6_AUTHORITY_REPORT)" \
		--output "$(DT_CB_ROUTE_TLS_V6_ROOT)/native"

test-default-task-callback-route-tls-v6-host:
	$(PYTHON) -I -S -B tests/test_default_task_callback_route_tls_v6_host.py \
		--native-report "$(DT_CB_ROUTE_TLS_V6_NATIVE_REPORT)" \
		--output "$(DT_CB_ROUTE_TLS_V6_HOST_ROOT)"

# Execute original TLS prepare and NONBLOCK begin/end; write actual returns
# into COMPLETE. prepare=0 remains pending and does not call COMPLETE.
# Full bridge/process cleanup are supplied; privileged TLS is not executed.
test-default-task-callback-route-tls-v6-boundary:
	$(call dt_cb_route_tls_v6_require,DT_CB_ROUTE_TLS_V6_NONBLOCK_REPORT)
	$(PYTHON) -I -S -B tests/test_default_task_callback_route_boundary_v6.py \
		--route-native-report "$(DT_CB_ROUTE_TLS_V6_NATIVE_REPORT)" \
		--nonblock-native-report "$(DT_CB_ROUTE_TLS_V6_NONBLOCK_REPORT)" \
		--output "$(DT_CB_ROUTE_TLS_V6_BOUNDARY_ROOT)"

# The additive saved checker retains both original host/boundary verifiers,
# their native gates, and exact provenance checks for both saved gate receipts.
# Fourteen receipt mutations must refuse. It executes no new native call.
verify-default-task-callback-route-tls-v6-saved:
	$(PYTHON) -I -S -B tests/default_task_callback_route_tls_v6_saved.py \
		--native-report "$(DT_CB_ROUTE_TLS_V6_NATIVE_REPORT)" \
		--host-report "$(DT_CB_ROUTE_TLS_V6_HOST_REPORT)" \
		--boundary-report "$(DT_CB_ROUTE_TLS_V6_BOUNDARY_REPORT)" \
		--output "$(DT_CB_ROUTE_TLS_V6_SAVED_RECEIPT)"

# Explicit recursion keeps dependent stages ordered even under make -j.
default-task-callback-route-tls-v6-all:
	+$(MAKE) -f tools/default_task_callback_route_tls_v6.mk check-default-task-callback-route-tls-v6-source
	+$(MAKE) -f tools/default_task_callback_route_tls_v6.mk build-default-task-callback-route-tls-v6-native
	+$(MAKE) -f tools/default_task_callback_route_tls_v6.mk test-default-task-callback-route-tls-v6-host
	+$(MAKE) -f tools/default_task_callback_route_tls_v6.mk test-default-task-callback-route-tls-v6-boundary
	+$(MAKE) -f tools/default_task_callback_route_tls_v6.mk verify-default-task-callback-route-tls-v6-saved
