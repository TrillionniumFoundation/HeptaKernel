# SPDX-License-Identifier: GPL-2.0-only
# Ordinary additive TLS PIT authority; no default runtime selection.
PYTHON ?= python3
DT_TLS_PIT_V3_ROOT ?= build/default-task-tls-authority-pit-v3
DT_TLS_PIT_V3_CORE_COMPILER ?= $(HEPTA_COMPILER)
DT_TLS_PIT_V3_DISJOINT_COMPILER_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
DT_TLS_PIT_V3_NATIVE_REPORT ?= $(DT_TLS_PIT_V3_ROOT)/native/report.json
DT_TLS_PIT_V3_HOST_ROOT ?= $(DT_TLS_PIT_V3_ROOT)/host
DT_TLS_PIT_V3_HOST_REPORT ?= $(DT_TLS_PIT_V3_HOST_ROOT)/report.json

dt_tls_pit_v3_require = $(if $(strip $($(1))),,$(error Set $(1) to an explicit qualified input path))

.PHONY: check-default-task-tls-authority-pit-v3-source build-default-task-tls-authority-pit-v3-native test-default-task-tls-authority-pit-v3-host verify-default-task-tls-authority-pit-v3-saved default-task-tls-authority-pit-v3-all

check-default-task-tls-authority-pit-v3-source:
	$(PYTHON) -I -S -B tools/author_default_task_tls_authority_pit_v3.py --check
	$(PYTHON) -I -S -B -c 'import json,sys; sys.path.insert(0,"tests"); import default_task_tls_authority_pit_v3_cases as cases; import default_task_tls_authority_pit_v3_oracle as model; seed=bytes(32); old=model.prior.cases(seed); rows=cases.cases(seed); assert all(new["name"]=="old-"+prior["name"] and new["operation"]==prior["operation"] and new["before"][:8]==prior["before"] and new["lengths"]==prior["lengths"] and new["bridge"]==prior["bridge"] and new["fixture_updates"]==prior["fixture_updates"] for prior,new in zip(old,rows[:len(old)],strict=True)); print(json.dumps(dict(status="PASS",preserved_v2_cases=len(old),cases=len(rows),native_calls=0,guest_executions=0),sort_keys=True))'

build-default-task-tls-authority-pit-v3-native:
	$(call dt_tls_pit_v3_require,DT_TLS_PIT_V3_CORE_COMPILER)
	$(call dt_tls_pit_v3_require,DT_TLS_PIT_V3_DISJOINT_COMPILER_DIR)
	$(PYTHON) -I -S -B tests/default_task_tls_authority_pit_v3_build_support.py \
		--core-compiler "$(DT_TLS_PIT_V3_CORE_COMPILER)" \
		--disjoint-compiler-dir "$(DT_TLS_PIT_V3_DISJOINT_COMPILER_DIR)" \
		--output "$(DT_TLS_PIT_V3_ROOT)/native"

test-default-task-tls-authority-pit-v3-host:
	$(PYTHON) -I -S -B tests/test_default_task_tls_authority_pit_v3_host.py \
		--native-report "$(DT_TLS_PIT_V3_NATIVE_REPORT)" --output "$(DT_TLS_PIT_V3_HOST_ROOT)"

verify-default-task-tls-authority-pit-v3-saved:
	$(PYTHON) -I -S -B tests/default_task_tls_authority_pit_v3_build_support.py \
		--verify "$(DT_TLS_PIT_V3_NATIVE_REPORT)"
	$(PYTHON) -I -S -B tests/test_default_task_tls_authority_pit_v3_host.py \
		--verify "$(DT_TLS_PIT_V3_HOST_REPORT)"

# These stages remain ordered when invoked through make -j.
default-task-tls-authority-pit-v3-all:
	+$(MAKE) -f tools/default_task_tls_authority_pit_v3.mk check-default-task-tls-authority-pit-v3-source
	+$(MAKE) -f tools/default_task_tls_authority_pit_v3.mk build-default-task-tls-authority-pit-v3-native
	+$(MAKE) -f tools/default_task_tls_authority_pit_v3.mk test-default-task-tls-authority-pit-v3-host
	+$(MAKE) -f tools/default_task_tls_authority_pit_v3.mk verify-default-task-tls-authority-pit-v3-saved
