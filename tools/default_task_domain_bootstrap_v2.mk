# SPDX-License-Identifier: GPL-2.0-only
# Ordinary v2 coordinator with unchanged v1 receipts and complete providers.
PYTHON ?= python3
DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_VM_REPORT ?= build/default-task-domain-vm-state-native/report.json
DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_OWNER_REPORT ?= build/default-task-domain-owner-v2-native/report.json
DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_V1_HOST_REPORT ?= build/default-task-domain-bootstrap-v1-host/report.json
DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_NATIVE ?= build/default-task-domain-bootstrap-v2-native
DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_HOST ?= build/default-task-domain-bootstrap-v2-host

.PHONY: default-task-domain-bootstrap-v2-source default-task-domain-bootstrap-v2-native default-task-domain-bootstrap-v2-host default-task-domain-bootstrap-v2-verify default-task-domain-bootstrap-v2-all

default-task-domain-bootstrap-v2-source:
	$(PYTHON) -I -S -B tools/author_default_task_domain_bootstrap_v2.py --check

default-task-domain-bootstrap-v2-native:
	$(PYTHON) -I -S -B tests/default_task_domain_bootstrap_v2_build_support.py --output "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_NATIVE)" --vm-native-report "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_VM_REPORT)" --owner-v2-native-report "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_OWNER_REPORT)"

default-task-domain-bootstrap-v2-host:
	$(PYTHON) -I -S -B tests/test_default_task_domain_bootstrap_v2_host.py --output "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_HOST)" --native-report "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_NATIVE)/report.json" --v1-host-report "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_V1_HOST_REPORT)"

# The host verifier also checks both complete native graphs and their stacks.
# Saved replay adds no compiler, native subject, or guest executions.
default-task-domain-bootstrap-v2-verify:
	$(PYTHON) -I -S -B tests/test_default_task_domain_bootstrap_v2_host.py --verify-report "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_HOST)/report.json"

default-task-domain-bootstrap-v2-all:
	+$(MAKE) -f tools/default_task_domain_bootstrap_v2.mk default-task-domain-bootstrap-v2-source
	+$(MAKE) -f tools/default_task_domain_bootstrap_v2.mk default-task-domain-bootstrap-v2-native
	+$(MAKE) -f tools/default_task_domain_bootstrap_v2.mk default-task-domain-bootstrap-v2-host
	+$(MAKE) -f tools/default_task_domain_bootstrap_v2.mk default-task-domain-bootstrap-v2-verify
