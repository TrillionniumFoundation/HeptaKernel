# Native HIA checked queue hlist-insert operations.
LINUX_HLIST_INSERT_V1_CORE_COMPILER ?=
LINUX_HLIST_INSERT_V1_DISJOINT_DIR ?=
LINUX_HLIST_INSERT_V1_OUTPUT ?= $(abspath build/linux-hlist-insert-v1-native)
LINUX_HLIST_INSERT_V1_REPORT ?= $(LINUX_HLIST_INSERT_V1_OUTPUT)/report.json

.PHONY: test-linux-hlist-insert-v1-source test-linux-hlist-insert-v1-native verify-linux-hlist-insert-v1-native
test-linux-hlist-insert-v1-source:
	$(PYTHON) -I -S -B tools/author_linux_hlist_insert_v1.py --check

test-linux-hlist-insert-v1-native: test-linux-hlist-insert-v1-source
	$(if $(strip $(LINUX_HLIST_INSERT_V1_CORE_COMPILER)),,$(error Set LINUX_HLIST_INSERT_V1_CORE_COMPILER to the pinned core executable))
	$(if $(strip $(LINUX_HLIST_INSERT_V1_DISJOINT_DIR)),,$(error Set LINUX_HLIST_INSERT_V1_DISJOINT_DIR to the qualified disjoint directory))
	$(PYTHON) -I -S -B tests/test_linux_hlist_insert_v1_native.py \
	  --core-compiler "$(LINUX_HLIST_INSERT_V1_CORE_COMPILER)" \
	  --disjoint-compiler-dir "$(LINUX_HLIST_INSERT_V1_DISJOINT_DIR)" \
	  --output "$(LINUX_HLIST_INSERT_V1_OUTPUT)"

verify-linux-hlist-insert-v1-native:
	$(PYTHON) -I -S -B tests/test_linux_hlist_insert_v1_native.py --verify-only "$(LINUX_HLIST_INSERT_V1_REPORT)"
