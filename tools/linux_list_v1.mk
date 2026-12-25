# Native HIA list operations over an exclusively owned offset arena.
LINUX_LIST_V1_CORE_COMPILER ?=
LINUX_LIST_V1_DISJOINT_DIR ?=
LINUX_LIST_V1_OUTPUT ?= $(abspath build/linux-list-v1-native)
LINUX_LIST_V1_REPORT ?= $(LINUX_LIST_V1_OUTPUT)/report.json

.PHONY: test-linux-list-v1-native verify-linux-list-v1-native
test-linux-list-v1-native:
	$(if $(strip $(LINUX_LIST_V1_CORE_COMPILER)),,$(error Set LINUX_LIST_V1_CORE_COMPILER to the pinned core executable))
	$(if $(strip $(LINUX_LIST_V1_DISJOINT_DIR)),,$(error Set LINUX_LIST_V1_DISJOINT_DIR to the qualified disjoint directory))
	$(PYTHON) -I -S -B tests/test_linux_list_v1_native.py \
	  --core-compiler "$(LINUX_LIST_V1_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(LINUX_LIST_V1_DISJOINT_DIR)" \
	  --output "$(LINUX_LIST_V1_OUTPUT)"

verify-linux-list-v1-native:
	$(PYTHON) -I -S -B tests/test_linux_list_v1_native.py --verify-only "$(LINUX_LIST_V1_REPORT)"
