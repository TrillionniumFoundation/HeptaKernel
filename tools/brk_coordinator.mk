# One fresh graph shared by the ordinary and physical campaigns.
DISK_INIT_BRK_COORDINATOR_NATIVE_OUTPUT ?= build/brk-coordinator-native
DISK_INIT_BRK_COORDINATOR_HOST_OUTPUT ?= build/brk-coordinator-host
DISK_INIT_BRK_COORDINATOR_GUEST_OUTPUT ?= build/brk-coordinator-guest
DISK_INIT_BRK_COORDINATOR_CI_OUTPUT ?= build/brk-coordinator-ci/report.json

.PHONY: build-native-brk-coordinator test-native-brk-coordinator-host
.PHONY: test-guest-brk-coordinator test-native-brk-coordinator
.PHONY: verify-native-brk-coordinator record-native-brk-coordinator-ci

build-native-brk-coordinator:
	$(PYTHON) -I -S -B tools/author_disk_init_brk_coordinator.py --check
	$(PYTHON) -I -S -B tests/disk_init_brk_coordinator_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" \
	  --output "$(DISK_INIT_BRK_COORDINATOR_NATIVE_OUTPUT)"

test-native-brk-coordinator-host: build-native-brk-coordinator
	$(PYTHON) -I -S -B tests/test_disk_init_brk_coordinator.py \
	  --native-report "$(DISK_INIT_BRK_COORDINATOR_NATIVE_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_BRK_COORDINATOR_HOST_OUTPUT)"

test-guest-brk-coordinator: build-native-brk-coordinator
	$(PYTHON) -I -S -B tests/test_guest_brk_coordinator_qemu.py \
	  --native-report "$(DISK_INIT_BRK_COORDINATOR_NATIVE_OUTPUT)/report.json" \
	  --qemu "$(QEMU)" --output "$(DISK_INIT_BRK_COORDINATOR_GUEST_OUTPUT)"

test-native-brk-coordinator: test-native-brk-coordinator-host test-guest-brk-coordinator

# Saved verification does not depend on the fresh build target.
verify-native-brk-coordinator:
	$(PYTHON) -I -S -B tests/test_disk_init_brk_coordinator.py \
	  --native-report "$(DISK_INIT_BRK_COORDINATOR_NATIVE_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_BRK_COORDINATOR_HOST_OUTPUT)" --verify-saved
	$(PYTHON) -I -S -B tests/test_guest_brk_coordinator_qemu.py \
	  --verify-saved "$(DISK_INIT_BRK_COORDINATOR_GUEST_OUTPUT)/report.json"

record-native-brk-coordinator-ci:
	$(PYTHON) -I -S -B tests/record_brk_coordinator_ci.py \
	  --native-report "$(DISK_INIT_BRK_COORDINATOR_NATIVE_OUTPUT)/report.json" \
	  --host-report "$(DISK_INIT_BRK_COORDINATOR_HOST_OUTPUT)/report.json" \
	  --guest-report "$(DISK_INIT_BRK_COORDINATOR_GUEST_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_BRK_COORDINATOR_CI_OUTPUT)"

include tools/brk_coordinator_linux.mk
