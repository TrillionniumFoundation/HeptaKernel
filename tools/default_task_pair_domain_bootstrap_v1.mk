# SPDX-License-Identifier: GPL-2.0-only
# Complete ordinary paired admission and two private domain graphs.
PYTHON ?= python3
DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_SINGLE_REPORT ?= build/default-task-domain-bootstrap-v2-native/report.json
DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_PROVIDER_DIRECTORY ?= build/pool-pair-original-providers
DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_COMPACT_COMPILER ?= build/compact-compiler/compiler-rebuilt-2
DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_COMPACT_REPORT ?= build/compact-compiler/report.json
DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_NATIVE ?= build/default-task-pair-domain-bootstrap-v1-native
DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_HOST ?= build/default-task-pair-domain-bootstrap-v1-host

.PHONY: default-task-pair-domain-bootstrap-v1-source default-task-pair-domain-bootstrap-v1-native default-task-pair-domain-bootstrap-v1-host default-task-pair-domain-bootstrap-v1-verify default-task-pair-domain-bootstrap-v1-all

default-task-pair-domain-bootstrap-v1-source:
	$(PYTHON) -I -S -B tools/author_default_task_pair_domain_bootstrap_v1.py

default-task-pair-domain-bootstrap-v1-native:
	$(PYTHON) -I -S -B tests/default_task_pair_domain_bootstrap_v1_build_support.py --output "$(DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_NATIVE)" --single-native-report "$(DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_SINGLE_REPORT)" --provider-directory "$(DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_PROVIDER_DIRECTORY)" --compact-compiler "$(DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_COMPACT_COMPILER)" --compact-release-report "$(DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_COMPACT_REPORT)"

default-task-pair-domain-bootstrap-v1-host:
	$(PYTHON) -I -S -B tests/test_default_task_pair_domain_bootstrap_v1_host.py --output "$(DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_HOST)" --native-report "$(DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_NATIVE)/report.json"

# This rereads every complete native object, gate, stack, root and lifetime.
# It adds no native compiler, component, privileged or guest executions.
default-task-pair-domain-bootstrap-v1-verify:
	$(PYTHON) -I -S -B tests/test_default_task_pair_domain_bootstrap_v1_host.py --verify-report "$(DEFAULT_TASK_PAIR_DOMAIN_BOOTSTRAP_V1_HOST)/report.json"

default-task-pair-domain-bootstrap-v1-all:
	+$(MAKE) -f tools/default_task_pair_domain_bootstrap_v1.mk default-task-pair-domain-bootstrap-v1-source
	+$(MAKE) -f tools/default_task_pair_domain_bootstrap_v1.mk default-task-pair-domain-bootstrap-v1-native
	+$(MAKE) -f tools/default_task_pair_domain_bootstrap_v1.mk default-task-pair-domain-bootstrap-v1-host
	+$(MAKE) -f tools/default_task_pair_domain_bootstrap_v1.mk default-task-pair-domain-bootstrap-v1-verify
