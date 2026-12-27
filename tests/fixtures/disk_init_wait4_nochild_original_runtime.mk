# Runtime consumers use one explicit provider selection through their final readback.
# The retained default remains selected until the promoted profile is qualified.
DISK_INIT_RUNTIME_PROFILE ?= frozen-open
DISK_INIT_RUNTIME_PROFILE_REPORT ?=
DISK_INIT_RUNTIME_BASELINE_REPORT ?=
disk_init_profile_report = $(if $(strip $(DISK_INIT_RUNTIME_PROFILE_REPORT)),$(DISK_INIT_RUNTIME_PROFILE_REPORT),$(DISK_INIT_RUNTIME_OUTPUT)/profile-report.json)
ifeq ($(DISK_INIT_RUNTIME_PROFILE),normalized-open)
DISK_INIT_RUNTIME_OUTPUT ?= build/disk-init-runtime-normalized
disk_init_runtime_consumer = $(PYTHON) -I -S -B tools/run_disk_init_runtime_consumer.py --profile normalized-open --profile-report "$(disk_init_profile_report)" --
else ifeq ($(DISK_INIT_RUNTIME_PROFILE),frozen-open)
DISK_INIT_RUNTIME_OUTPUT ?= build/disk-init-runtime
disk_init_runtime_consumer = $(PYTHON) -B
else
$(error DISK_INIT_RUNTIME_PROFILE must be frozen-open or normalized-open)
endif

# Standalone fixed single-process disk boot, built independently of test disks.
HEPTA_USER_VIEWS_COMPILER_DIR ?= .toolchain/user-views-compiler
HEPTA_ANONCALL_COMPILER_DIR ?= .toolchain/anoncall-compiler
HEPTA_BOOTCALL_COMPILER_DIR ?= .toolchain/bootcall-compiler
HEPTA_TIMERCALL_COMPILER_DIR ?= build/timercall-compiler
DISK_INIT_RUNTIME_REPORT ?=
disk_init_runtime_report = $(if $(strip $(DISK_INIT_RUNTIME_REPORT)),$(DISK_INIT_RUNTIME_REPORT),$(DISK_INIT_RUNTIME_OUTPUT)/report.json)
DISK_INIT_RUNTIME_TEST_OUTPUT ?= build/disk-init-runtime-guest
DISK_INIT_RUNTIME_READONLY_OUTPUT ?= build/disk-init-runtime-readonly-guest
DISK_INIT_LARGE_DIRECTORIES_TEST_OUTPUT ?= build/disk-init-large-directories-guest
DISK_INIT_LARGE_DIRECTORIES_FIXTURE_OUTPUT ?= build/disk-init-large-directories-fixture
DISK_INIT_RUNTIME_CACHE_TEST_OUTPUT ?= build/disk-init-runtime-cache-test
DISK_INIT_BOOT_STACK_TEST_OUTPUT ?= build/disk-init-boot-stack-host
DISK_INIT_EXEC_FETCH_TEST_OUTPUT ?= build/disk-init-exec-fetch-host
DISK_INIT_EXEC_FETCH_RUNTIME_TEST_OUTPUT ?= build/disk-init-exec-fetch-guest
DISK_INIT_EXEC_PREPARE_TEST_OUTPUT ?= build/disk-init-exec-prepare-host
DISK_INIT_EXEC_START_TEST_OUTPUT ?= build/disk-init-exec-start-host
DISK_INIT_EXEC_START_BINDING_TEST_OUTPUT ?= build/disk-init-exec-start-binding
DISK_INIT_STACK_START_TEST_OUTPUT ?= build/disk-init-stack-start-host
DISK_INIT_STACK_START_BINDING_TEST_OUTPUT ?= build/disk-init-stack-start-binding
DISK_INIT_CONTEXT_START_TEST_OUTPUT ?= build/disk-init-context-start-host
DISK_INIT_CONTEXT_START_BINDING_TEST_OUTPUT ?= build/disk-init-context-start-binding
DISK_INIT_PAGES_START_TEST_OUTPUT ?= build/disk-init-pages-start-host
DISK_INIT_PAGES_START_BINDING_TEST_OUTPUT ?= build/disk-init-pages-start-binding
DISK_INIT_ANON_START_TEST_OUTPUT ?= build/disk-init-anon-start-host
DISK_INIT_ANON_START_BINDING_TEST_OUTPUT ?= build/disk-init-anon-start-binding
DISK_INIT_PAGING_START_TEST_OUTPUT ?= build/disk-init-paging-start-host
DISK_INIT_PAGING_START_BINDING_TEST_OUTPUT ?= build/disk-init-paging-start-binding
DISK_INIT_CALLBACK_OBSERVE_TEST_OUTPUT ?= build/disk-init-callback-observe-host
DISK_INIT_CALLBACK_OBSERVE_TRANSPORT_TEST_OUTPUT ?= build/disk-init-callback-observe-transport
DISK_INIT_CALLBACK_OBSERVE_BINDING_TEST_OUTPUT ?= build/disk-init-callback-observe-binding
DISK_INIT_CALLBACK_FINISH_TEST_OUTPUT ?= build/disk-init-callback-finish-host
DISK_INIT_CALLBACK_FINISH_TRANSPORT_TEST_OUTPUT ?= build/disk-init-callback-finish-transport
DISK_INIT_CALLBACK_FINISH_BINDING_TEST_OUTPUT ?= build/disk-init-callback-finish-binding
DISK_INIT_CALLBACK_FINISH_STACK_TEST_OUTPUT ?= build/disk-init-callback-finish-stack
DISK_INIT_STOP_START_TEST_OUTPUT ?= build/disk-init-stop-start-host
DISK_INIT_STOP_START_TRANSPORT_TEST_OUTPUT ?= build/disk-init-stop-start-transport
DISK_INIT_STOP_START_BINDING_TEST_OUTPUT ?= build/disk-init-stop-start-binding
DISK_INIT_ACTIVATION_START_TEST_OUTPUT ?= build/disk-init-activation-start-host
DISK_INIT_ACTIVATION_START_TRANSPORT_TEST_OUTPUT ?= build/disk-init-activation-start-transport
DISK_INIT_ACTIVATION_START_BINDING_TEST_OUTPUT ?= build/disk-init-activation-start-binding
DISK_INIT_IMPORT_PREPARE_TEST_OUTPUT ?= build/disk-init-import-prepare-host
DISK_INIT_IMPORT_PREPARE_TRANSPORT_TEST_OUTPUT ?= build/disk-init-import-prepare-transport
DISK_INIT_IMPORT_PREPARE_BINDING_TEST_OUTPUT ?= build/disk-init-import-prepare-binding
DISK_INIT_DEVICE_PREPARE_TEST_OUTPUT ?= build/disk-init-device-prepare-host
DISK_INIT_DEVICE_PREPARE_TRANSPORT_TEST_OUTPUT ?= build/disk-init-device-prepare-transport
DISK_INIT_DEVICE_PREPARE_BINDING_TEST_OUTPUT ?= build/disk-init-device-prepare-binding
DISK_INIT_DESCRIPTOR_START_TEST_OUTPUT ?= build/disk-init-descriptor-start-host
DISK_INIT_DESCRIPTOR_START_TRANSPORT_TEST_OUTPUT ?= build/disk-init-descriptor-start-transport
DISK_INIT_DESCRIPTOR_START_BINDING_TEST_OUTPUT ?= build/disk-init-descriptor-start-binding
DISK_INIT_PAGING_ACTIVATE_TEST_OUTPUT ?= build/disk-init-paging-activate-host
DISK_INIT_PAGING_ACTIVATE_TRANSPORT_TEST_OUTPUT ?= build/disk-init-paging-activate-transport
DISK_INIT_PAGING_ACTIVATE_BINDING_TEST_OUTPUT ?= build/disk-init-paging-activate-binding
DISK_INIT_EXIT_PUBLISH_TEST_OUTPUT ?= build/disk-init-exit-publish-host
DISK_INIT_EXIT_PUBLISH_TRANSPORT_TEST_OUTPUT ?= build/disk-init-exit-publish-transport
DISK_INIT_EXIT_PUBLISH_BINDING_TEST_OUTPUT ?= build/disk-init-exit-publish-binding
DISK_INIT_SYSCALL_EXIT_STACK_TEST_OUTPUT ?= build/disk-init-syscall-exit-stack-host
DISK_INIT_FAULT_PUBLISH_TEST_OUTPUT ?= build/disk-init-fault-publish-host
DISK_INIT_FAULT_PUBLISH_TRANSPORT_TEST_OUTPUT ?= build/disk-init-fault-publish-transport
DISK_INIT_FAULT_PUBLISH_BINDING_TEST_OUTPUT ?= build/disk-init-fault-publish-binding
DISK_INIT_RESOURCE_LAYOUT_TEST_OUTPUT ?= build/disk-init-resource-layout-controls
VFS_FRAME_BRIDGE_TEST_OUTPUT ?= build/vfs-frame-bridge-host
DISK_INIT_ELF_LAYOUT_TEST_OUTPUT ?= build/disk-init-elf-layout-host
DISK_INIT_START_STACK_TEST_OUTPUT ?= build/disk-init-start-stack-host
DISK_INIT_PROCESS_TEST_OUTPUT ?= build/disk-init-process-guest
VFS_FSTAT_TEST_OUTPUT ?= build/vfs-fstat-host
DISK_INIT_USER_PAGING_TEST_OUTPUT ?= build/disk-init-user-paging-host
DISK_INIT_DESCRIPTOR_TEST_OUTPUT ?= build/disk-init-descriptor-host
DISK_INIT_ELF_PAGES_TEST_OUTPUT ?= build/disk-init-elf-pages-host
DISK_INIT_USER_CONTEXT_TEST_OUTPUT ?= build/disk-init-user-context-host
NATIVE_CR3_RELOAD_TEST_OUTPUT ?= build/native-cr3-reload
NATIVE_PIC_MASK_ALL_TEST_OUTPUT ?= build/native-pic-mask-all
NATIVE_STOP_REPORT_TEST_OUTPUT ?= build/native-stop-report
DISK_INIT_STOP_PATHS_TEST_OUTPUT ?= build/disk-init-stop-paths
DISK_INIT_MEMORY_START_TEST_OUTPUT ?= build/disk-init-memory-start-host
DISK_INIT_MEMORY_START_BINDING_TEST_OUTPUT ?= build/disk-init-memory-start-binding
DISK_INIT_MEMORY_ADMIT_TEST_OUTPUT ?= build/disk-init-memory-admit-host
DISK_INIT_MEMORY_ADMIT_BINDING_TEST_OUTPUT ?= build/disk-init-memory-admit-binding
DISK_INIT_PMM_TEST_OUTPUT ?= build/disk-init-pmm-host
DISK_INIT_PMM_RUNTIME_TEST_OUTPUT ?= build/disk-init-pmm-runtime
DISK_INIT_USER_MEMORY_CLAIM_TEST_OUTPUT ?= build/disk-init-user-memory-claim-host
DISK_INIT_ANON_MODEL_TEST_OUTPUT ?= build/disk-init-anon-model-host
DISK_INIT_ANON_OWNERSHIP_TEST_OUTPUT ?= build/disk-init-anon-ownership-host
DISK_INIT_ANON_COORDINATOR_TEST_OUTPUT ?= build/disk-init-anon-coordinator-host
DISK_INIT_ANON_RUNTIME_TEST_OUTPUT ?= build/disk-init-anon-runtime-guest
DISK_INIT_MPROTECT_RUNTIME_TEST_OUTPUT ?= build/disk-init-mprotect-runtime-guest
DISK_INIT_MPROTECT_FAULT_TEST_OUTPUT ?= build/disk-init-mprotect-faults
DISK_INIT_USERCOPY_PLAN_TEST_OUTPUT ?= build/disk-init-usercopy-plan-host
DISK_INIT_USERCOPY_RUNTIME_TEST_OUTPUT ?= build/disk-init-usercopy-runtime-guest
DISK_INIT_OWNED_FSTAT_RUNTIME_TEST_OUTPUT ?= build/disk-init-owned-fstat-runtime-guest
DISK_INIT_OWNED_PIO_RUNTIME_TEST_OUTPUT ?= build/disk-init-owned-pio-runtime-guest
DISK_INIT_OWNED_STAT_RUNTIME_TEST_OUTPUT ?= build/disk-init-owned-stat-runtime-guest
DISK_INIT_OWNED_STAT_METADATA_TEST_OUTPUT ?= build/disk-init-owned-stat-metadata-host
DISK_INIT_OWNED_PATH_RUNTIME_TEST_OUTPUT ?= build/disk-init-owned-path-runtime-guest
DISK_INIT_OWNED_PATH_CALLER_TEST_OUTPUT ?= build/disk-init-owned-path-caller-host
DISK_INIT_OWNED_OPEN_RUNTIME_TEST_OUTPUT ?= build/disk-init-owned-open-runtime-guest
DISK_INIT_OWNED_OPEN_CALLER_TEST_OUTPUT ?= build/disk-init-owned-open-caller-host
DISK_INIT_OWNED_IOVEC_RUNTIME_TEST_OUTPUT ?= build/disk-init-owned-iovec-runtime-guest
DISK_INIT_OWNED_IOVEC_CALLER_TEST_OUTPUT ?= build/disk-init-owned-iovec-caller-host
DISK_INIT_OWNED_PIOV_RUNTIME_TEST_OUTPUT ?= build/disk-init-owned-piov-runtime-guest
DISK_INIT_OWNED_PIOV_CALLER_TEST_OUTPUT ?= build/disk-init-owned-piov-caller-host
DISK_INIT_OWNED_PIOV2_RUNTIME_TEST_OUTPUT ?= build/disk-init-owned-piov2-runtime-guest
DISK_INIT_OWNED_PIOV2_CALLER_TEST_OUTPUT ?= build/disk-init-owned-piov2-caller-host
DISK_INIT_OWNED_FIONREAD_RUNTIME_TEST_OUTPUT ?= build/disk-init-owned-fionread-runtime-guest
DISK_INIT_OWNED_FIONREAD_CALLER_TEST_OUTPUT ?= build/disk-init-owned-fionread-caller-host
DISK_INIT_IOCTL_CLOEXEC_RUNTIME_TEST_OUTPUT ?= build/disk-init-ioctl-cloexec-runtime-guest
DISK_INIT_IOCTL_CLOEXEC_CALLER_TEST_OUTPUT ?= build/disk-init-ioctl-cloexec-caller-host
DISK_INIT_IOCTL_CLOEXEC_PREPARE_OUTPUT ?= build/disk-init-ioctl-cloexec-programs
DISK_INIT_CLOEXEC_REFERENCE_REPORT ?= build/linux-owned-cloexec-reference/report.json
VFS_PATH_STAT_TEST_OUTPUT ?= build/vfs-path-stat-host
VFS_NEWFSTATAT_TEST_OUTPUT ?= build/vfs-newfstatat-host
DISK_INIT_PATH_STAT_RUNTIME_TEST_OUTPUT ?= build/disk-init-path-stat-runtime-guest
DISK_INIT_NEWFSTATAT_RUNTIME_TEST_OUTPUT ?= build/disk-init-newfstatat-runtime-guest
DISK_INIT_ANON_ZERO_READERS_TEST_OUTPUT ?= build/disk-init-anon-zero-readers

# Resolve component receipts only when a dependent recipe executes. Runtime
# coordinators may add directories while preserving these authoritative roles.
define disk_init_component_report
"$$($(PYTHON) -c 'import functools,json,sys; print(functools.reduce(dict.__getitem__,sys.argv[2].split("."),json.load(open(sys.argv[1]))["native"])["path"])' "$(disk_init_runtime_report)" "$(1)")"
endef

.PHONY: test-native-disk-init-callback-observe test-disk-init-callback-observe-transport test-disk-init-callback-observe-binding
.PHONY: test-native-disk-init-callback-finish test-disk-init-callback-finish-transport test-disk-init-callback-finish-binding test-disk-init-callback-finish-stack
.PHONY: test-native-disk-init-import-prepare test-disk-init-import-prepare-transport test-disk-init-import-prepare-binding
test-native-disk-init-import-prepare: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_import_prepare.py \
	  --native-report $(call disk_init_component_report,import_prepare_report) \
	  --output "$(DISK_INIT_IMPORT_PREPARE_TEST_OUTPUT)"

test-disk-init-import-prepare-transport: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_import_prepare_transport.py \
	  --native-report $(call disk_init_component_report,import_prepare_report) \
	  --output "$(DISK_INIT_IMPORT_PREPARE_TRANSPORT_TEST_OUTPUT)"

test-disk-init-import-prepare-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_import_prepare_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_IMPORT_PREPARE_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-device-prepare test-disk-init-device-prepare-transport test-disk-init-device-prepare-binding
test-native-disk-init-device-prepare: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_device_prepare.py \
	  --native-report $(call disk_init_component_report,device_prepare_report) \
	  --output "$(DISK_INIT_DEVICE_PREPARE_TEST_OUTPUT)"

test-disk-init-device-prepare-transport: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_device_prepare_transport.py \
	  --native-report $(call disk_init_component_report,device_prepare_report) \
	  --output "$(DISK_INIT_DEVICE_PREPARE_TRANSPORT_TEST_OUTPUT)"

test-disk-init-device-prepare-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_device_prepare_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_DEVICE_PREPARE_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-descriptor-start test-disk-init-descriptor-start-transport test-disk-init-descriptor-start-binding
test-native-disk-init-descriptor-start: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_descriptor_start.py \
	  --native-report $(call disk_init_component_report,descriptor_start_report) \
	  --output "$(DISK_INIT_DESCRIPTOR_START_TEST_OUTPUT)"

test-disk-init-descriptor-start-transport: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_descriptor_start_transport.py \
	  --native-report $(call disk_init_component_report,descriptor_start_report) \
	  --output "$(DISK_INIT_DESCRIPTOR_START_TRANSPORT_TEST_OUTPUT)"

test-disk-init-descriptor-start-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_descriptor_start_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_DESCRIPTOR_START_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-paging-activate test-disk-init-paging-activate-transport test-disk-init-paging-activate-binding
test-native-disk-init-paging-activate: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_paging_activate.py \
	  --native-report $(call disk_init_component_report,paging_activate_report) \
	  --output "$(DISK_INIT_PAGING_ACTIVATE_TEST_OUTPUT)"

test-disk-init-paging-activate-transport: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_paging_activate_transport.py \
	  --native-report $(call disk_init_component_report,paging_activate_report) \
	  --output "$(DISK_INIT_PAGING_ACTIVATE_TRANSPORT_TEST_OUTPUT)"

test-disk-init-paging-activate-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_paging_activate_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_PAGING_ACTIVATE_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-activation-start test-disk-init-activation-start-transport test-disk-init-activation-start-binding
test-native-disk-init-activation-start: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_activation_start.py \
	  --native-report $(call disk_init_component_report,activation_start_report) \
	  --output "$(DISK_INIT_ACTIVATION_START_TEST_OUTPUT)"

test-disk-init-activation-start-transport: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_activation_start_transport.py \
	  --native-report $(call disk_init_component_report,activation_start_report) \
	  --output "$(DISK_INIT_ACTIVATION_START_TRANSPORT_TEST_OUTPUT)"

test-disk-init-activation-start-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_activation_start_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_ACTIVATION_START_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-stop-start test-disk-init-stop-start-transport test-disk-init-stop-start-binding
test-native-disk-init-stop-start: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_stop_start.py \
	  --native-report $(call disk_init_component_report,stop_start_report) \
	  --output "$(DISK_INIT_STOP_START_TEST_OUTPUT)"

test-disk-init-stop-start-transport: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_stop_start_transport.py \
	  --native-report $(call disk_init_component_report,stop_start_report) \
	  --output "$(DISK_INIT_STOP_START_TRANSPORT_TEST_OUTPUT)"

test-disk-init-stop-start-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_stop_start_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_STOP_START_BINDING_TEST_OUTPUT)"

test-native-disk-init-callback-finish: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_callback_finish.py \
	  --native-report $(call disk_init_component_report,callback_finish_report) \
	  --output "$(DISK_INIT_CALLBACK_FINISH_TEST_OUTPUT)"

test-disk-init-callback-finish-transport: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_callback_finish_transport.py \
	  --native-report $(call disk_init_component_report,callback_finish_report) \
	  --output "$(DISK_INIT_CALLBACK_FINISH_TRANSPORT_TEST_OUTPUT)"

test-disk-init-callback-finish-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_callback_finish_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_CALLBACK_FINISH_BINDING_TEST_OUTPUT)"

test-disk-init-callback-finish-stack: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_callback_finish_stack.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_CALLBACK_FINISH_STACK_TEST_OUTPUT)"

test-native-disk-init-callback-observe: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_callback_observe.py \
	  --native-report $(call disk_init_component_report,callback_observe_report) \
	  --output "$(DISK_INIT_CALLBACK_OBSERVE_TEST_OUTPUT)"

test-disk-init-callback-observe-transport: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_callback_observe_transport.py \
	  --native-report $(call disk_init_component_report,callback_observe_report) \
	  --output "$(DISK_INIT_CALLBACK_OBSERVE_TRANSPORT_TEST_OUTPUT)"

test-disk-init-callback-observe-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_callback_observe_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_CALLBACK_OBSERVE_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-exit-publish test-disk-init-exit-publish-transport test-disk-init-exit-publish-binding test-disk-init-syscall-exit-stack
test-native-disk-init-exit-publish: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_exit_publish.py \
	  --native-report $(call disk_init_component_report,exit_publish_report) \
	  --output "$(DISK_INIT_EXIT_PUBLISH_TEST_OUTPUT)"

test-disk-init-exit-publish-transport: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_exit_publish_transport.py \
	  --native-report $(call disk_init_component_report,exit_publish_report) \
	  --output "$(DISK_INIT_EXIT_PUBLISH_TRANSPORT_TEST_OUTPUT)"

test-disk-init-exit-publish-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_exit_publish_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_EXIT_PUBLISH_BINDING_TEST_OUTPUT)"

test-disk-init-syscall-exit-stack: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_syscall_exit_stack.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --exit-kind hia-exit-publish-v1 \
	  --callback-kind hia-callback-observe-v1 \
	  --dispatch-kind native-dispatch \
	  --output "$(DISK_INIT_SYSCALL_EXIT_STACK_TEST_OUTPUT)"

.PHONY: test-native-disk-init-fault-publish test-disk-init-fault-publish-transport test-disk-init-fault-publish-binding
test-native-disk-init-fault-publish: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_fault_publish.py \
	  --native-report $(call disk_init_component_report,fault_publish_report) \
	  --output "$(DISK_INIT_FAULT_PUBLISH_TEST_OUTPUT)"

test-disk-init-fault-publish-transport: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_fault_publish_transport.py \
	  --native-report $(call disk_init_component_report,fault_publish_report) \
	  --output "$(DISK_INIT_FAULT_PUBLISH_TRANSPORT_TEST_OUTPUT)"

test-disk-init-fault-publish-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_fault_publish_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_FAULT_PUBLISH_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-anon-zero-readers
test-native-disk-init-anon-zero-readers:
	$(PYTHON) -B tests/test_disk_init_anon_zero_readers.py \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --output "$(DISK_INIT_ANON_ZERO_READERS_TEST_OUTPUT)"

.PHONY: test-disk-init-resource-layout
test-disk-init-resource-layout: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_resource_layout.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_RESOURCE_LAYOUT_TEST_OUTPUT)"

DISK_INIT_ARENA_ENTRY_TEST_OUTPUT ?= build/disk-init-arena-entry-guest
.PHONY: test-disk-init-arena-entry
test-disk-init-arena-entry: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_arena_entry.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_ARENA_ENTRY_TEST_OUTPUT)"

.PHONY: test-disk-init-boot-stack
test-disk-init-boot-stack: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_boot_stack.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_BOOT_STACK_TEST_OUTPUT)"

.PHONY: test-native-disk-init-anon-coordinator test-disk-init-anon-runtime test-disk-init-mprotect-runtime test-disk-init-mprotect-faults
test-native-disk-init-anon-coordinator: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_anon_coordinator.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --kernel-compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" \
	  --output "$(DISK_INIT_ANON_COORDINATOR_TEST_OUTPUT)"

test-disk-init-anon-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_anon_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_ANON_RUNTIME_TEST_OUTPUT)"

test-disk-init-mprotect-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_mprotect_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_MPROTECT_RUNTIME_TEST_OUTPUT)"

test-disk-init-mprotect-faults: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_mprotect_faults.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_MPROTECT_FAULT_TEST_OUTPUT)"

.PHONY: test-native-disk-init-usercopy-plan
test-native-disk-init-usercopy-plan:
	$(PYTHON) -B tests/test_disk_init_usercopy_plan.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DISK_INIT_USERCOPY_PLAN_TEST_OUTPUT)"

.PHONY: test-disk-init-usercopy-runtime
test-disk-init-usercopy-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_usercopy_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_USERCOPY_RUNTIME_TEST_OUTPUT)"

.PHONY: test-disk-init-owned-fstat-runtime
test-disk-init-owned-fstat-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_fstat_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_OWNED_FSTAT_RUNTIME_TEST_OUTPUT)"

.PHONY: test-native-vfs-path-stat
.PHONY: test-disk-init-owned-pio-runtime
test-disk-init-owned-pio-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_pio_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_OWNED_PIO_RUNTIME_TEST_OUTPUT)"

.PHONY: test-disk-init-ioctl-cloexec-runtime test-disk-init-ioctl-cloexec-caller test-disk-init-ioctl-cloexec-prepare
test-disk-init-ioctl-cloexec-prepare:
	$(PYTHON) -B tests/test_disk_init_ioctl_cloexec_runtime.py --prepare-only \
	  --output "$(DISK_INIT_IOCTL_CLOEXEC_PREPARE_OUTPUT)"

test-disk-init-ioctl-cloexec-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_ioctl_cloexec_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --linux-reference-report "$(DISK_INIT_CLOEXEC_REFERENCE_REPORT)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_IOCTL_CLOEXEC_RUNTIME_TEST_OUTPUT)"

test-disk-init-ioctl-cloexec-caller: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_ioctl_cloexec_frame.py \
	  --native-report $(call disk_init_component_report,usercopy_frame_report) \
	  --owner-report $(call disk_init_component_report,usercopy_providers.cloexec_report) \
	  --fionread-report $(call disk_init_component_report,usercopy_providers.fionread_report) \
	  --linux-reference-report "$(DISK_INIT_CLOEXEC_REFERENCE_REPORT)" \
	  --output "$(DISK_INIT_IOCTL_CLOEXEC_CALLER_TEST_OUTPUT)"

.PHONY: test-disk-init-owned-fionread-runtime test-disk-init-owned-fionread-caller
test-disk-init-owned-fionread-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_fionread_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_OWNED_FIONREAD_RUNTIME_TEST_OUTPUT)"

test-disk-init-owned-fionread-caller: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_fionread_frame.py \
	  --native-report $(call disk_init_component_report,usercopy_frame_report) \
	  --owner-report $(call disk_init_component_report,usercopy_providers.fionread_report) \
	  --output "$(DISK_INIT_OWNED_FIONREAD_CALLER_TEST_OUTPUT)"

.PHONY: test-disk-init-owned-piov2-runtime test-disk-init-owned-piov2-caller
test-disk-init-owned-piov2-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_piov2_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_OWNED_PIOV2_RUNTIME_TEST_OUTPUT)"

test-disk-init-owned-piov2-caller: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_piov2_frame.py \
	  --native-report $(call disk_init_component_report,usercopy_frame_report) \
	  --providers-report $(call disk_init_component_report,usercopy_providers_report) \
	  --output "$(DISK_INIT_OWNED_PIOV2_CALLER_TEST_OUTPUT)"

.PHONY: test-disk-init-owned-piov-runtime test-disk-init-owned-piov-caller
test-disk-init-owned-piov-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_piov_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_OWNED_PIOV_RUNTIME_TEST_OUTPUT)"

test-disk-init-owned-piov-caller: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_piov_frame.py \
	  --native-report $(call disk_init_component_report,usercopy_frame_report) \
	  --providers-report $(call disk_init_component_report,usercopy_providers_report) \
	  --output "$(DISK_INIT_OWNED_PIOV_CALLER_TEST_OUTPUT)"

.PHONY: test-disk-init-owned-iovec-runtime test-disk-init-owned-iovec-caller
test-disk-init-owned-iovec-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_iovec_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_OWNED_IOVEC_RUNTIME_TEST_OUTPUT)"

test-disk-init-owned-iovec-caller: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_iovec_frame.py \
	  --native-report $(call disk_init_component_report,usercopy_frame_report) \
	  --providers-report $(call disk_init_component_report,usercopy_providers_report) \
	  --output "$(DISK_INIT_OWNED_IOVEC_CALLER_TEST_OUTPUT)"

.PHONY: test-disk-init-owned-open-runtime test-disk-init-owned-open-caller
test-disk-init-owned-open-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_open_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_OWNED_OPEN_RUNTIME_TEST_OUTPUT)"

test-disk-init-owned-open-caller: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_open_frame.py \
	  --native-report $(call disk_init_component_report,usercopy_frame_report) \
	  --providers-report $(call disk_init_component_report,usercopy_providers_report) \
	  --output "$(DISK_INIT_OWNED_OPEN_CALLER_TEST_OUTPUT)"

.PHONY: test-disk-init-owned-stat-runtime test-disk-init-owned-stat-metadata
.PHONY: test-disk-init-owned-path-runtime test-disk-init-owned-path-caller
test-disk-init-owned-path-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_stat_runtime.py --owned-paths \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_OWNED_PATH_RUNTIME_TEST_OUTPUT)"

test-disk-init-owned-path-caller: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_path_frame.py \
	  --native-report $(call disk_init_component_report,usercopy_frame_report) \
	  --output "$(DISK_INIT_OWNED_PATH_CALLER_TEST_OUTPUT)"

test-disk-init-owned-stat-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_stat_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_OWNED_STAT_RUNTIME_TEST_OUTPUT)"

test-disk-init-owned-stat-metadata: disk-init-runtime
	$(disk_init_runtime_consumer) tests/vfs_path_stat_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(DISK_INIT_OWNED_STAT_METADATA_TEST_OUTPUT)-original-path"
	$(disk_init_runtime_consumer) tests/test_disk_init_owned_stat_metadata.py \
	  --provider-report $(call disk_init_component_report,usercopy_providers_report) \
	  --original-path-report "$(DISK_INIT_OWNED_STAT_METADATA_TEST_OUTPUT)-original-path/report.json" \
	  --output "$(DISK_INIT_OWNED_STAT_METADATA_TEST_OUTPUT)"

test-native-vfs-path-stat:
	$(PYTHON) -B tests/test_x86_vfs_path_stat.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(VFS_PATH_STAT_TEST_OUTPUT)"

.PHONY: test-native-vfs-newfstatat
test-native-vfs-newfstatat:
	$(PYTHON) -B tests/test_x86_vfs_newfstatat.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(VFS_NEWFSTATAT_TEST_OUTPUT)"

.PHONY: test-disk-init-path-stat-runtime
test-disk-init-path-stat-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_path_stat_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_PATH_STAT_RUNTIME_TEST_OUTPUT)"

.PHONY: test-disk-init-newfstatat-runtime
test-disk-init-newfstatat-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_newfstatat_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_NEWFSTATAT_RUNTIME_TEST_OUTPUT)"

.PHONY: test-native-disk-init-anon-ownership
test-native-disk-init-anon-ownership:
	$(PYTHON) -B tests/test_disk_init_anon_ownership.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(DISK_INIT_ANON_OWNERSHIP_TEST_OUTPUT)"

.PHONY: test-native-disk-init-anon-model
test-native-disk-init-anon-model:
	$(PYTHON) -B tests/test_disk_init_anon_model.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(DISK_INIT_ANON_MODEL_TEST_OUTPUT)"

DISK_INIT_LOADER_ALIAS_RETIRE_REFERENCE_OUTPUT ?= build/disk-init-loader-alias-retire-reference
DISK_INIT_LOADER_ALIAS_RETIRE_REFUSAL_OUTPUT ?= build/disk-init-loader-alias-retire-refusal

.PHONY: test-disk-init-loader-alias-retire-reference test-disk-init-loader-alias-retire-refusal
test-disk-init-loader-alias-retire-reference:
	$(PYTHON) -B tests/test_disk_init_loader_alias_retire_reference.py \
	  --output "$(DISK_INIT_LOADER_ALIAS_RETIRE_REFERENCE_OUTPUT)"

test-disk-init-loader-alias-retire-refusal: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_loader_alias_retire_refusal.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_LOADER_ALIAS_RETIRE_REFUSAL_OUTPUT)"

.PHONY: test-native-disk-init-user-memory-claim
test-native-disk-init-user-memory-claim: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_user_memory_claim.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_USER_MEMORY_CLAIM_TEST_OUTPUT)"

.PHONY: test-native-disk-init-memory-admit test-disk-init-memory-admit-binding
test-native-disk-init-memory-admit: disk-init-runtime
	$(disk_init_runtime_consumer) tests/disk_init_memory_admit_build_support.py \
	  --provider-report $(call disk_init_component_report,memory_report) \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DISK_INIT_MEMORY_ADMIT_TEST_OUTPUT)/native"
	$(disk_init_runtime_consumer) tests/test_disk_init_memory_admit.py \
	  --native-report "$(DISK_INIT_MEMORY_ADMIT_TEST_OUTPUT)/native/report.json" \
	  --output "$(DISK_INIT_MEMORY_ADMIT_TEST_OUTPUT)/host"

test-disk-init-memory-admit-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_memory_admit_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_MEMORY_ADMIT_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-memory-start test-disk-init-memory-start-binding
test-native-disk-init-memory-start: disk-init-runtime
	$(disk_init_runtime_consumer) tests/disk_init_memory_start_build_support.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DISK_INIT_MEMORY_START_TEST_OUTPUT)/native"
	$(disk_init_runtime_consumer) tests/test_disk_init_memory_start.py \
	  --native-report "$(DISK_INIT_MEMORY_START_TEST_OUTPUT)/native/report.json" \
	  --output "$(DISK_INIT_MEMORY_START_TEST_OUTPUT)/host"

test-disk-init-memory-start-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_memory_start_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_MEMORY_START_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-pmm test-disk-init-pmm-runtime
test-native-disk-init-pmm: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_pmm.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_PMM_TEST_OUTPUT)"

test-disk-init-pmm-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_pmm_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_PMM_RUNTIME_TEST_OUTPUT)"

.PHONY: test-native-stop-report test-disk-init-stop-paths
test-native-stop-report:
	$(PYTHON) -B tests/test_disk_init_stop_report.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_STOP_REPORT_TEST_OUTPUT)"

test-disk-init-stop-paths: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_stop_paths.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_STOP_PATHS_TEST_OUTPUT)"

.PHONY: test-native-pic-mask-all test-disk-init-pic-observer
test-native-pic-mask-all:
	$(PYTHON) -B tests/test_x86_pic_mask_all.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-elf "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_PIC_MASK_ALL_TEST_OUTPUT)"

test-disk-init-pic-observer:
	$(PYTHON) -B tests/test_disk_init_pic_observer.py
DISK_INIT_CR3_REFUSAL_TEST_OUTPUT ?= build/disk-init-cr3-refusal

.PHONY: test-disk-init-cr3-refusal
test-disk-init-cr3-refusal: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_cr3_refusal.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_CR3_REFUSAL_TEST_OUTPUT)"

.PHONY: test-native-cr3-reload
test-native-cr3-reload:
	$(PYTHON) -B tests/test_x86_cr3_reload.py \
	  --compiler-dir "$(HEPTA_KERNEL_COMPILER_DIR)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(NATIVE_CR3_RELOAD_TEST_OUTPUT)"

.PHONY: disk-init-runtime test-disk-init-runtime test-disk-init-runtime-cache
.PHONY: test-native-vfs-frame-bridge
.PHONY: test-disk-init-runtime-readonly
.PHONY: test-native-disk-init-elf-layout test-native-disk-init-start-stack test-disk-init-process
.PHONY: test-native-vfs-fstat
.PHONY: test-native-disk-init-user-paging
.PHONY: test-native-disk-init-descriptors test-native-disk-init-elf-pages
.PHONY: test-native-disk-init-user-context
.PHONY: test-disk-init-activation-observer
test-disk-init-activation-observer:
	$(PYTHON) -B tests/test_disk_init_activation_observer.py

test-native-disk-init-descriptors: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_descriptor_tables.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_DESCRIPTOR_TEST_OUTPUT)"

test-native-disk-init-elf-pages: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_elf_pages.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_ELF_PAGES_TEST_OUTPUT)"

test-native-disk-init-user-context: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_user_context.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_USER_CONTEXT_TEST_OUTPUT)"

test-native-disk-init-user-paging: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_user_paging.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_USER_PAGING_TEST_OUTPUT)"

test-native-vfs-fstat:
	$(PYTHON) -B tests/test_x86_vfs_fstat.py \
	  --compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --output "$(VFS_FSTAT_TEST_OUTPUT)"

ifeq ($(DISK_INIT_RUNTIME_PROFILE),normalized-open)
ifneq ($(strip $(DISK_INIT_RUNTIME_REPORT)),)
disk-init-runtime:
	$(PYTHON) -I -S -B tools/ensure_disk_init_open_normalized_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" --profile-report "$(disk_init_profile_report)"

test-disk-init-runtime-cache:
	$(error test-disk-init-runtime-cache requires a managed cache; unset DISK_INIT_RUNTIME_REPORT)
else
disk-init-runtime:
	$(PYTHON) -I -S -B tools/ensure_disk_init_open_normalized_runtime.py $(EXT2_VFS_BRIDGE_COMPILERS) --irq-compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" --user-views-compiler-dir "$(HEPTA_USER_VIEWS_COMPILER_DIR)" --anoncall-compiler-dir "$(HEPTA_ANONCALL_COMPILER_DIR)" --bootcall-compiler-dir "$(HEPTA_BOOTCALL_COMPILER_DIR)" --timercall-compiler-dir "$(HEPTA_TIMERCALL_COMPILER_DIR)" \
	  $(if $(strip $(DISK_INIT_RUNTIME_BASELINE_REPORT)),--baseline-report "$(DISK_INIT_RUNTIME_BASELINE_REPORT)",) \
	  --output "$(DISK_INIT_RUNTIME_OUTPUT)"

test-disk-init-runtime-cache: disk-init-runtime
	$(PYTHON) -I -S -B tests/test_disk_init_runtime_profile_cache.py $(EXT2_VFS_BRIDGE_COMPILERS) --irq-compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" --user-views-compiler-dir "$(HEPTA_USER_VIEWS_COMPILER_DIR)" --anoncall-compiler-dir "$(HEPTA_ANONCALL_COMPILER_DIR)" --bootcall-compiler-dir "$(HEPTA_BOOTCALL_COMPILER_DIR)" --timercall-compiler-dir "$(HEPTA_TIMERCALL_COMPILER_DIR)" \
	  $(if $(strip $(DISK_INIT_RUNTIME_BASELINE_REPORT)),--baseline-report "$(DISK_INIT_RUNTIME_BASELINE_REPORT)",) \
	  --runtime-cache "$(DISK_INIT_RUNTIME_OUTPUT)" --output "$(DISK_INIT_RUNTIME_CACHE_TEST_OUTPUT)"
endif
else
ifneq ($(strip $(DISK_INIT_RUNTIME_REPORT)),)
disk-init-runtime:
	$(PYTHON) -B tools/ensure_disk_init_runtime.py --runtime-report "$(disk_init_runtime_report)"

test-disk-init-runtime-cache:
	$(error test-disk-init-runtime-cache requires a managed cache; unset DISK_INIT_RUNTIME_REPORT)
else
disk-init-runtime:
	$(PYTHON) -B tools/ensure_disk_init_runtime.py $(EXT2_VFS_BRIDGE_COMPILERS) --irq-compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" --user-views-compiler-dir "$(HEPTA_USER_VIEWS_COMPILER_DIR)" --anoncall-compiler-dir "$(HEPTA_ANONCALL_COMPILER_DIR)" --bootcall-compiler-dir "$(HEPTA_BOOTCALL_COMPILER_DIR)" --timercall-compiler-dir "$(HEPTA_TIMERCALL_COMPILER_DIR)" \
	  --output "$(DISK_INIT_RUNTIME_OUTPUT)"

test-disk-init-runtime-cache: disk-init-runtime
	$(PYTHON) -B tests/test_disk_init_build_cache.py $(EXT2_VFS_BRIDGE_COMPILERS) --irq-compiler-dir "$(HEPTA_IRQ_USER_COMPILER_DIR)" --vm-views-compiler-dir "$(HEPTA_VM_VIEWS_COMPILER_DIR)" --user-views-compiler-dir "$(HEPTA_USER_VIEWS_COMPILER_DIR)" --anoncall-compiler-dir "$(HEPTA_ANONCALL_COMPILER_DIR)" --bootcall-compiler-dir "$(HEPTA_BOOTCALL_COMPILER_DIR)" --timercall-compiler-dir "$(HEPTA_TIMERCALL_COMPILER_DIR)" \
	  --runtime-cache "$(DISK_INIT_RUNTIME_OUTPUT)" \
	  --output "$(DISK_INIT_RUNTIME_CACHE_TEST_OUTPUT)"
endif

endif
test-disk-init-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_RUNTIME_TEST_OUTPUT)"

test-native-vfs-frame-bridge: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_vfs_frame_bridge.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(VFS_FRAME_BRIDGE_TEST_OUTPUT)"

.PHONY: test-disk-init-large-directories test-disk-init-large-directories-fixture
test-disk-init-large-directories: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_large_directories.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_LARGE_DIRECTORIES_TEST_OUTPUT)"

test-disk-init-large-directories-fixture:
	$(PYTHON) -B tests/test_disk_init_large_directories.py --fixture-only \
	  --output "$(DISK_INIT_LARGE_DIRECTORIES_FIXTURE_OUTPUT)"

test-disk-init-runtime-readonly: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --readonly-media --output "$(DISK_INIT_RUNTIME_READONLY_OUTPUT)"

test-native-disk-init-elf-layout: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_elf_layout.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_ELF_LAYOUT_TEST_OUTPUT)"

test-disk-init-process: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_process.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_PROCESS_TEST_OUTPUT)"

test-native-disk-init-start-stack: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_start_stack.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_START_STACK_TEST_OUTPUT)"

DISK_INIT_TIMER_TEST_OUTPUT ?= build/disk-init-timer
.PHONY: test-disk-init-timer
test-disk-init-timer: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_timer.py --runtime-report "$(disk_init_runtime_report)" --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" --output "$(DISK_INIT_TIMER_TEST_OUTPUT)"

.PHONY: test-native-disk-init-exec-prepare test-native-disk-init-exec-fetch test-disk-init-exec-fetch-runtime
test-native-disk-init-exec-prepare: disk-init-runtime
	$(disk_init_runtime_consumer) tests/disk_init_exec_prepare_build_support.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DISK_INIT_EXEC_PREPARE_TEST_OUTPUT)/native"
	$(disk_init_runtime_consumer) tests/test_disk_init_exec_prepare.py \
	  --native-report "$(DISK_INIT_EXEC_PREPARE_TEST_OUTPUT)/native/report.json" \
	  --output "$(DISK_INIT_EXEC_PREPARE_TEST_OUTPUT)/host"

test-native-disk-init-exec-fetch: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_exec_fetch.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DISK_INIT_EXEC_FETCH_TEST_OUTPUT)"

test-disk-init-exec-fetch-runtime: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_exec_fetch_runtime.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --qemu "$(QEMU)" --qemu-binary "$(if $(strip $(QEMU_BINARY)),$(QEMU_BINARY),$(QEMU))" \
	  --output "$(DISK_INIT_EXEC_FETCH_RUNTIME_TEST_OUTPUT)"

.PHONY: test-native-disk-init-exec-start test-disk-init-exec-start-binding
test-native-disk-init-exec-start: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_exec_start.py \
	  --native-report $(call disk_init_component_report,exec_start_report) \
	  --output "$(DISK_INIT_EXEC_START_TEST_OUTPUT)"

test-disk-init-exec-start-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_exec_start_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_EXEC_START_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-stack-start test-disk-init-stack-start-binding
test-native-disk-init-stack-start: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_stack_start.py \
	  --native-report $(call disk_init_component_report,stack_start_report) \
	  --output "$(DISK_INIT_STACK_START_TEST_OUTPUT)"

test-disk-init-stack-start-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_stack_start_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_STACK_START_BINDING_TEST_OUTPUT)"


.PHONY: test-native-disk-init-context-start test-disk-init-context-start-binding
test-native-disk-init-context-start: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_context_start.py \
	  --native-report $(call disk_init_component_report,context_start_report) \
	  --output "$(DISK_INIT_CONTEXT_START_TEST_OUTPUT)"

test-disk-init-context-start-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_context_start_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_CONTEXT_START_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-pages-start test-disk-init-pages-start-binding
test-native-disk-init-pages-start: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_pages_start.py \
	  --native-report $(call disk_init_component_report,pages_start_report) \
	  --output "$(DISK_INIT_PAGES_START_TEST_OUTPUT)"

test-disk-init-pages-start-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_pages_start_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_PAGES_START_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-anon-start test-disk-init-anon-start-binding
test-native-disk-init-anon-start: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_anon_start.py \
	  --native-report $(call disk_init_component_report,anon_start_report) \
	  --output "$(DISK_INIT_ANON_START_TEST_OUTPUT)"

test-disk-init-anon-start-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_anon_start_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_ANON_START_BINDING_TEST_OUTPUT)"

.PHONY: test-native-disk-init-paging-start test-disk-init-paging-start-binding
test-native-disk-init-paging-start: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_paging_start.py \
	  --native-report $(call disk_init_component_report,paging_start_report) \
	  --output "$(DISK_INIT_PAGING_START_TEST_OUTPUT)"

test-disk-init-paging-start-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_paging_start_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_PAGING_START_BINDING_TEST_OUTPUT)"

# Separate IST1 proof; the synchronous boot proof retains its original policy.
DISK_INIT_FAULT_STACK_TEST_OUTPUT ?= build/disk-init-fault-stack-host
.PHONY: test-disk-init-fault-stack
test-disk-init-fault-stack: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_fault_stack.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --capture-kind hia-fault-publish-v1 \
	  --output "$(DISK_INIT_FAULT_STACK_TEST_OUTPUT)"

DISK_INIT_TIMER_ACTIVATE_BINDING_TEST_OUTPUT ?= build/disk-init-timer-activate-binding
.PHONY: test-disk-init-timer-activate-binding
test-disk-init-timer-activate-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_timer_activate_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_TIMER_ACTIVATE_BINDING_TEST_OUTPUT)"

DISK_INIT_LOADER_ALIAS_START_BINDING_TEST_OUTPUT ?= build/disk-init-loader-alias-start-binding
DISK_INIT_LOADER_ALIAS_START_BINDING_REPLAY_OUTPUT ?= build/disk-init-loader-alias-start-binding-replay
.PHONY: test-disk-init-loader-alias-start-binding verify-disk-init-loader-alias-start-binding
test-disk-init-loader-alias-start-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_loader_alias_start_runtime_binding.py \
	  --runtime-report "$(disk_init_runtime_report)" \
	  --output "$(DISK_INIT_LOADER_ALIAS_START_BINDING_TEST_OUTPUT)"

verify-disk-init-loader-alias-start-binding: disk-init-runtime
	$(disk_init_runtime_consumer) tests/test_disk_init_loader_alias_start_runtime_binding.py \
	  --verify-only "$(DISK_INIT_LOADER_ALIAS_START_BINDING_TEST_OUTPUT)/report.json" \
	  --output "$(DISK_INIT_LOADER_ALIAS_START_BINDING_REPLAY_OUTPUT)"
