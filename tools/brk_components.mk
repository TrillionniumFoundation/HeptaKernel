# Ordinary heap records and shared ownership, separate from runtime activation.
DISK_INIT_BRK_INIT_NATIVE_OUTPUT ?= build/brk-init-native
DISK_INIT_BRK_PLAN_NATIVE_OUTPUT ?= build/brk-init-plan-native
DISK_INIT_BRK_INIT_HOST_OUTPUT ?= build/brk-init-host
DISK_INIT_COMBINED_OWNER_OUTPUT ?= build/combined-owner-host
DISK_INIT_COMBINED_OWNER_STACK_OUTPUT ?= build/combined-owner-stack

.PHONY: test-native-disk-init-brk-init test-native-disk-init-combined-ownership
.PHONY: check-native-disk-init-combined-ownership-stack test-native-brk-components

test-native-disk-init-brk-init:
	$(PYTHON) -B tests/disk_init_brk_init_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DISK_INIT_BRK_INIT_NATIVE_OUTPUT)"
	$(PYTHON) -B tests/disk_init_brk_plan_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DISK_INIT_BRK_PLAN_NATIVE_OUTPUT)"
	$(PYTHON) -B tests/test_disk_init_brk_init.py \
	  --native-report "$(DISK_INIT_BRK_INIT_NATIVE_OUTPUT)/report.json" \
	  --plan-native-report "$(DISK_INIT_BRK_PLAN_NATIVE_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_BRK_INIT_HOST_OUTPUT)"

test-native-disk-init-combined-ownership:
	$(PYTHON) -B tests/test_disk_init_combined_ownership.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(DISK_INIT_COMBINED_OWNER_OUTPUT)"

check-native-disk-init-combined-ownership-stack: test-native-disk-init-combined-ownership
	$(PYTHON) -B tools/check_disk_init_combined_ownership_stack.py \
	  --source-root . \
	  --build-report "$(DISK_INIT_COMBINED_OWNER_OUTPUT)/native/report.json" \
	  --host-report "$(DISK_INIT_COMBINED_OWNER_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_COMBINED_OWNER_STACK_OUTPUT)/report.json"

test-native-brk-components: test-native-disk-init-brk-init check-native-disk-init-combined-ownership-stack

DISK_INIT_BRK_SHADOW_NATIVE_OUTPUT ?= build/brk-shadow-native
DISK_INIT_BRK_SHADOW_HOST_OUTPUT ?= build/brk-shadow-host

.PHONY: test-native-disk-init-brk-shadow
test-native-disk-init-brk-shadow:
	$(PYTHON) -B tests/disk_init_brk_shadow_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DISK_INIT_BRK_SHADOW_NATIVE_OUTPUT)"
	$(PYTHON) -B tests/test_disk_init_brk_shadow.py \
	  --native-report "$(DISK_INIT_BRK_SHADOW_NATIVE_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_BRK_SHADOW_HOST_OUTPUT)"

test-native-brk-components: test-native-disk-init-brk-shadow
