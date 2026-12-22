# SPDX-License-Identifier: GPL-2.0-only
# Additive ordinary IRQ-aware TLS transfer; no default runtime selection.
PYTHON ?= python3
TLS_PIT_V3_ROOT ?= build/tls-taskpair-transfer-pit-v3
TLS_PIT_V3_CORE_COMPILER ?= $(HEPTA_COMPILER)
TLS_PIT_V3_DISJOINT_COMPILER_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
TLS_PIT_V3_NATIVE_REPORT ?= $(TLS_PIT_V3_ROOT)/native/report.json
TLS_PIT_V3_HOST_ROOT ?= $(TLS_PIT_V3_ROOT)/host
TLS_PIT_V3_HOST_REPORT ?= $(TLS_PIT_V3_HOST_ROOT)/report.json

tls_pit_v3_require = $(if $(strip $($(1))),,$(error Set $(1) to an explicit qualified input path))

.PHONY: check-tls-taskpair-transfer-pit-v3-source build-tls-taskpair-transfer-pit-v3-native test-tls-taskpair-transfer-pit-v3-host verify-tls-taskpair-transfer-pit-v3-saved tls-taskpair-transfer-pit-v3-all

check-tls-taskpair-transfer-pit-v3-source:
	$(PYTHON) -I -S -B tools/author_tls_taskpair_transfer_pit_v3.py --check
	$(PYTHON) -I -S -B -c 'import json,sys; sys.path.insert(0,"tests"); import tls_taskpair_transfer_pit_v3_oracle as model; seed=bytes(32); original=model.old.cases(seed); rows=model.cases(seed); assert rows[:len(original)]==original; print(json.dumps(dict(status="PASS",preserved_original_cases=len(original),cases=len(rows),native_calls=0,guest_boots=0),sort_keys=True))'

build-tls-taskpair-transfer-pit-v3-native:
	$(call tls_pit_v3_require,TLS_PIT_V3_CORE_COMPILER)
	$(call tls_pit_v3_require,TLS_PIT_V3_DISJOINT_COMPILER_DIR)
	$(PYTHON) -I -S -B tests/tls_taskpair_transfer_pit_v3_build_support.py \
		--core-compiler "$(TLS_PIT_V3_CORE_COMPILER)" \
		--disjoint-compiler-dir "$(TLS_PIT_V3_DISJOINT_COMPILER_DIR)" \
		--output "$(TLS_PIT_V3_ROOT)/native"

test-tls-taskpair-transfer-pit-v3-host:
	$(PYTHON) -I -S -B tests/test_tls_taskpair_transfer_pit_v3_host.py \
		--native-report "$(TLS_PIT_V3_NATIVE_REPORT)" --output "$(TLS_PIT_V3_HOST_ROOT)"

verify-tls-taskpair-transfer-pit-v3-saved:
	$(PYTHON) -I -S -B tests/tls_taskpair_transfer_pit_v3_build_support.py \
		--verify "$(TLS_PIT_V3_NATIVE_REPORT)"
	$(PYTHON) -I -S -B tests/test_tls_taskpair_transfer_pit_v3_host.py \
		--verify "$(TLS_PIT_V3_HOST_REPORT)"

# Serial stages preserve fresh-build and saved-evidence ordering under make -j.
tls-taskpair-transfer-pit-v3-all:
	+$(MAKE) -f tools/tls_taskpair_transfer_pit_v3.mk check-tls-taskpair-transfer-pit-v3-source
	+$(MAKE) -f tools/tls_taskpair_transfer_pit_v3.mk build-tls-taskpair-transfer-pit-v3-native
	+$(MAKE) -f tools/tls_taskpair_transfer_pit_v3.mk test-tls-taskpair-transfer-pit-v3-host
	+$(MAKE) -f tools/tls_taskpair_transfer_pit_v3.mk verify-tls-taskpair-transfer-pit-v3-saved
