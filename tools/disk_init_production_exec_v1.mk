# SPDX-License-Identifier: GPL-2.0-only
# Explicit qualification of the private exec vector and combined plan owners.
DISK_INIT_PRODUCTION_EXEC_PYTHON ?= $(if $(strip $(PYTHON)),$(PYTHON),python3)
DISK_INIT_PRODUCTION_EXEC_CORE_COMPILER ?= $(HEPTA_COMPILER)
DISK_INIT_PRODUCTION_EXEC_VIEWS_DIR ?= $(HEPTA_LINK_VIEWS_COMPILER_DIR)
DISK_INIT_PRODUCTION_EXEC_DISJOINT_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)
DISK_INIT_PRODUCTION_EXEC_OUTPUT ?= $(abspath build/disk-init-production-exec-v1)
DISK_INIT_PRODUCTION_EXEC_VECTORS_NATIVE ?= $(DISK_INIT_PRODUCTION_EXEC_OUTPUT)/vectors-native
DISK_INIT_PRODUCTION_EXEC_VECTORS_HOST ?= $(DISK_INIT_PRODUCTION_EXEC_OUTPUT)/vectors-host
DISK_INIT_PRODUCTION_EXEC_VECTORS_REPLAY ?= $(DISK_INIT_PRODUCTION_EXEC_OUTPUT)/vectors-replay
DISK_INIT_PRODUCTION_EXEC_PLAN_NATIVE ?= $(DISK_INIT_PRODUCTION_EXEC_OUTPUT)/plan-native
DISK_INIT_PRODUCTION_EXEC_PLAN_HOST ?= $(DISK_INIT_PRODUCTION_EXEC_OUTPUT)/plan-host
DISK_INIT_PRODUCTION_EXEC_PLAN_REPLAY ?= $(DISK_INIT_PRODUCTION_EXEC_OUTPUT)/plan-replay

.PHONY: check-disk-init-production-exec-vectors-v1 build-disk-init-production-exec-vectors-v1 test-disk-init-production-exec-vectors-v1 verify-disk-init-production-exec-vectors-v1 build-disk-init-production-exec-plan-v1 test-disk-init-production-exec-plan-v1 verify-disk-init-production-exec-plan-v1 disk-init-production-exec-v1-all

check-disk-init-production-exec-vectors-v1:
	$(DISK_INIT_PRODUCTION_EXEC_PYTHON) -I -S -B tools/author_disk_init_production_exec_vectors_v1.py

build-disk-init-production-exec-vectors-v1: check-disk-init-production-exec-vectors-v1
	$(if $(strip $(DISK_INIT_PRODUCTION_EXEC_CORE_COMPILER)),,$(error Set DISK_INIT_PRODUCTION_EXEC_CORE_COMPILER))
	$(if $(strip $(DISK_INIT_PRODUCTION_EXEC_DISJOINT_DIR)),,$(error Set DISK_INIT_PRODUCTION_EXEC_DISJOINT_DIR))
	$(DISK_INIT_PRODUCTION_EXEC_PYTHON) -I -S -B tests/disk_init_production_exec_vectors_v1_build_support.py \
	  --core-compiler "$(DISK_INIT_PRODUCTION_EXEC_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(DISK_INIT_PRODUCTION_EXEC_DISJOINT_DIR)" \
	  --output "$(DISK_INIT_PRODUCTION_EXEC_VECTORS_NATIVE)"

test-disk-init-production-exec-vectors-v1: build-disk-init-production-exec-vectors-v1
	$(DISK_INIT_PRODUCTION_EXEC_PYTHON) -I -S -B tests/test_disk_init_production_exec_vectors_v1.py \
	  --native-report "$(DISK_INIT_PRODUCTION_EXEC_VECTORS_NATIVE)/report.json" \
	  --output "$(DISK_INIT_PRODUCTION_EXEC_VECTORS_HOST)"

verify-disk-init-production-exec-vectors-v1:
	$(DISK_INIT_PRODUCTION_EXEC_PYTHON) -I -S -B tests/test_disk_init_production_exec_vectors_v1.py \
	  --replay-report "$(DISK_INIT_PRODUCTION_EXEC_VECTORS_HOST)/report.json" \
	  --output "$(DISK_INIT_PRODUCTION_EXEC_VECTORS_REPLAY)"

build-disk-init-production-exec-plan-v1: build-disk-init-production-exec-vectors-v1
	$(if $(strip $(DISK_INIT_PRODUCTION_EXEC_VIEWS_DIR)),,$(error Set DISK_INIT_PRODUCTION_EXEC_VIEWS_DIR))
	$(DISK_INIT_PRODUCTION_EXEC_PYTHON) -I -S -B tests/disk_init_production_exec_plan_v1_build_support.py \
	  --core-compiler "$(DISK_INIT_PRODUCTION_EXEC_CORE_COMPILER)" \
	  --views-compiler-dir "$(DISK_INIT_PRODUCTION_EXEC_VIEWS_DIR)" \
	  --disjoint-compiler-dir "$(DISK_INIT_PRODUCTION_EXEC_DISJOINT_DIR)" \
	  --vectors-report "$(DISK_INIT_PRODUCTION_EXEC_VECTORS_NATIVE)/report.json" \
	  --output "$(DISK_INIT_PRODUCTION_EXEC_PLAN_NATIVE)"

test-disk-init-production-exec-plan-v1: build-disk-init-production-exec-plan-v1
	$(DISK_INIT_PRODUCTION_EXEC_PYTHON) -I -S -B tests/test_disk_init_production_exec_plan_v1.py \
	  --native-report "$(DISK_INIT_PRODUCTION_EXEC_PLAN_NATIVE)/report.json" \
	  --output "$(DISK_INIT_PRODUCTION_EXEC_PLAN_HOST)"

verify-disk-init-production-exec-plan-v1:
	$(DISK_INIT_PRODUCTION_EXEC_PYTHON) -I -S -B tests/test_disk_init_production_exec_plan_v1.py \
	  --replay-report "$(DISK_INIT_PRODUCTION_EXEC_PLAN_HOST)/report.json" \
	  --output "$(DISK_INIT_PRODUCTION_EXEC_PLAN_REPLAY)"

disk-init-production-exec-v1-all: test-disk-init-production-exec-vectors-v1 test-disk-init-production-exec-plan-v1
	$(DISK_INIT_PRODUCTION_EXEC_PYTHON) -I -S -B tests/test_disk_init_production_exec_vectors_v1.py \
	  --replay-report "$(DISK_INIT_PRODUCTION_EXEC_VECTORS_HOST)/report.json" \
	  --output "$(DISK_INIT_PRODUCTION_EXEC_VECTORS_REPLAY)"
	$(DISK_INIT_PRODUCTION_EXEC_PYTHON) -I -S -B tests/test_disk_init_production_exec_plan_v1.py \
	  --replay-report "$(DISK_INIT_PRODUCTION_EXEC_PLAN_HOST)/report.json" \
	  --output "$(DISK_INIT_PRODUCTION_EXEC_PLAN_REPLAY)"
