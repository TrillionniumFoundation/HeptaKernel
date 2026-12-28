# SPDX-License-Identifier: GPL-2.0-only
DT_CB_PRODUCER_V7_ROOT ?= /tmp/heptakernel-callback-producer-v7
DT_CB_PRODUCER_V7_NATIVE_REPORT ?= $(DT_CB_PRODUCER_V7_ROOT)/native/report.json
DT_CB_PRODUCER_V7_HOST_REPORT ?= $(DT_CB_PRODUCER_V7_ROOT)/host/report.json
DT_CB_PRODUCER_V7_CORE_COMPILER ?= $(HEPTA_COMPILER)
DT_CB_PRODUCER_V7_DISJOINT_DIR ?= $(HEPTA_LINK_DISJOINT_COMPILER_DIR)

.PHONY: default-task-callback-producer-tls-v7-source default-task-callback-producer-tls-v7-native default-task-callback-producer-tls-v7-host verify-default-task-callback-producer-tls-v7-saved default-task-callback-producer-tls-v7-all

default-task-callback-producer-tls-v7-source:
	python3 -I -S -B tools/author_default_task_callback_producer_tls_v7.py --check

default-task-callback-producer-tls-v7-native:
	python3 -I -S -B tests/default_task_callback_producer_tls_v7_build_support.py --core-compiler "$(DT_CB_PRODUCER_V7_CORE_COMPILER)" --disjoint-compiler-dir "$(DT_CB_PRODUCER_V7_DISJOINT_DIR)" --output "$(DT_CB_PRODUCER_V7_ROOT)/native"

default-task-callback-producer-tls-v7-host:
	python3 -I -S -B tests/test_default_task_callback_producer_tls_v7_host.py --native-report "$(DT_CB_PRODUCER_V7_NATIVE_REPORT)" --output "$(DT_CB_PRODUCER_V7_ROOT)/host"

verify-default-task-callback-producer-tls-v7-saved:
	python3 -I -S -B tests/test_default_task_callback_producer_tls_v7_host.py --verify "$(DT_CB_PRODUCER_V7_HOST_REPORT)"

# Sequential recursive recipes preserve build-before-execute even with make -j.
default-task-callback-producer-tls-v7-all:
	$(MAKE) -f tools/default_task_callback_producer_tls_v7.mk default-task-callback-producer-tls-v7-source
	$(MAKE) -f tools/default_task_callback_producer_tls_v7.mk default-task-callback-producer-tls-v7-native
	$(MAKE) -f tools/default_task_callback_producer_tls_v7.mk default-task-callback-producer-tls-v7-host
	$(MAKE) -f tools/default_task_callback_producer_tls_v7.mk verify-default-task-callback-producer-tls-v7-saved
