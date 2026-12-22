# Explicit ordinary composition: original paging/VM and versioned owner v2.
DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_VM_REPORT ?= build/default-task-domain-vm-state-native/report.json
DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_OWNER_REPORT ?= build/default-task-domain-owner-v2-native/report.json
DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_NATIVE ?= build/default-task-domain-bootstrap-v1-native
DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_HOST ?= build/default-task-domain-bootstrap-v1-host

.PHONY: default-task-domain-bootstrap-v1-source default-task-domain-bootstrap-v1-native default-task-domain-bootstrap-v1-host default-task-domain-bootstrap-v1-verify default-task-domain-bootstrap-v1-all

default-task-domain-bootstrap-v1-source:
	python3 tools/author_default_task_domain_bootstrap_v1.py

default-task-domain-bootstrap-v1-native:
	python3 tests/default_task_domain_bootstrap_v1_build_support.py --output "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_NATIVE)" --vm-native-report "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_VM_REPORT)" --owner-v2-native-report "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_OWNER_REPORT)"

default-task-domain-bootstrap-v1-host:
	python3 tests/test_default_task_domain_bootstrap_v1_host.py --output "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_HOST)" --native-report "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_NATIVE)/report.json"

# Saved-only verification adds zero compiler, native subject or guest calls.
default-task-domain-bootstrap-v1-verify:
	python3 tests/default_task_domain_bootstrap_v1_build_support.py --verify-report "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_NATIVE)/report.json"
	python3 tests/test_default_task_domain_bootstrap_v1_host.py --verify-report "$(DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_HOST)/report.json"

# Recursive recipes order dependencies even under make -j.
default-task-domain-bootstrap-v1-all:
	$(MAKE) -f tools/default_task_domain_bootstrap_v1.mk default-task-domain-bootstrap-v1-source
	$(MAKE) -f tools/default_task_domain_bootstrap_v1.mk default-task-domain-bootstrap-v1-native
	$(MAKE) -f tools/default_task_domain_bootstrap_v1.mk default-task-domain-bootstrap-v1-host
	$(MAKE) -f tools/default_task_domain_bootstrap_v1.mk default-task-domain-bootstrap-v1-verify
