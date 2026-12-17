set -eu
# Publish and qualify the shared immutable runtime before concurrent readers.
# Keep all original make variables and each target's internal command order.
run_runtime_make() {
  make "$@" \
    PYTHON=python3 \
    HEPTA_COMPILER=build/ext2-syscall-core-compiler/native-compiler \
    HEPTA_KERNEL_COMPILER_DIR=build/ext2-syscall-kernel-compiler \
    HEPTA_LINK_VIEWS_COMPILER_DIR=build/ext2-syscall-views-compiler \
    HEPTA_LINK_SUBVIEWS_COMPILER_DIR=build/ext2-syscall-subviews-compiler \
    HEPTA_LINK_DISJOINT_COMPILER_DIR=build/ext2-syscall-disjoint-compiler \
    HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=build/ext2-syscall-capture-compiler \
    HEPTA_USER_FRAME_COMPILER_DIR=build/ext2-syscall-frame-compiler \
    QEMU=/usr/bin/qemu-system-x86_64 \
    QEMU_BINARY=/usr/bin/qemu-system-x86_64 \
    NATIVE_DISK_BOOT_MEMORY_OUTPUT=build/disk-boot-memory-host \
    HEPTA_IRQ_USER_COMPILER_DIR=build/ext2-syscall-irq-compiler \
    HEPTA_VM_VIEWS_COMPILER_DIR=build/ext2-syscall-vm-views-compiler \
    HEPTA_USER_VIEWS_COMPILER_DIR=build/ext2-syscall-user-views-compiler \
    HEPTA_ANONCALL_COMPILER_DIR=build/ext2-syscall-anoncall-compiler \
    HEPTA_BOOTCALL_COMPILER_DIR=build/ext2-syscall-bootcall-compiler \
    HEPTA_TLS_SNAPSHOT_COMPILER=build/ext2-syscall-tls-producers/snapshot-compiler \
    HEPTA_KERNEL_TLS_COMPILER_REPORT=build/ext2-syscall-tls-producers/kernel-tls/producer/report.json \
    HEPTA_TLSCALL_COMPILER_DIR=build/ext2-syscall-tls-producers/tlscall \
    DISK_INIT_RUNTIME_OUTPUT=build/disk-init-runtime \
    DISK_INIT_BOOT_OBSERVE_TEST_OUTPUT=build/disk-init-boot-observe-host \
    DISK_INIT_BOOT_OBSERVE_BINDING_TEST_OUTPUT=build/disk-init-boot-observe-binding \
    DISK_INIT_PAGING_ACTIVATE_TEST_OUTPUT=build/disk-init-paging-activate-host \
    DISK_INIT_PAGING_ACTIVATE_BINDING_TEST_OUTPUT=build/disk-init-paging-activate-binding \
    DISK_INIT_ACTIVATION_START_TEST_OUTPUT=build/disk-init-activation-start-host \
    DISK_INIT_ACTIVATION_START_BINDING_TEST_OUTPUT=build/disk-init-activation-start-binding \
    DISK_INIT_STOP_START_TEST_OUTPUT=build/disk-init-stop-start-host \
    DISK_INIT_STOP_START_BINDING_TEST_OUTPUT=build/disk-init-stop-start-binding \
    DISK_INIT_BOOT_PROGRESS_TEST_OUTPUT=build/disk-init-boot-progress-host \
    DISK_INIT_BOOT_PROGRESS_BINDING_TEST_OUTPUT=build/disk-init-boot-progress-binding \
    DISK_INIT_STORAGE_PREPARE_TEST_OUTPUT=build/disk-init-storage-prepare-host \
    DISK_INIT_STORAGE_PREPARE_BINDING_TEST_OUTPUT=build/disk-init-storage-prepare-binding \
    DISK_INIT_CALLBACK_FINISH_TEST_OUTPUT=build/disk-init-callback-finish-host \
    DISK_INIT_CALLBACK_FINISH_BINDING_TEST_OUTPUT=build/disk-init-callback-finish-binding \
    DISK_INIT_CALLBACK_OBSERVE_TEST_OUTPUT=build/disk-init-callback-observe-host \
    DISK_INIT_CALLBACK_OBSERVE_TRANSPORT_TEST_OUTPUT=build/disk-init-callback-observe-transport \
    DISK_INIT_CALLBACK_OBSERVE_BINDING_TEST_OUTPUT=build/disk-init-callback-observe-binding \
    DISK_INIT_EXIT_PUBLISH_TEST_OUTPUT=build/disk-init-exit-publish-host \
    DISK_INIT_EXIT_PUBLISH_TRANSPORT_TEST_OUTPUT=build/disk-init-exit-publish-transport \
    DISK_INIT_EXIT_PUBLISH_BINDING_TEST_OUTPUT=build/disk-init-exit-publish-binding \
    DISK_INIT_SYSCALL_EXIT_STACK_TEST_OUTPUT=build/disk-init-syscall-exit-stack-host \
    DISK_INIT_FAULT_PUBLISH_TEST_OUTPUT=build/disk-init-fault-publish-host \
    DISK_INIT_FAULT_PUBLISH_TRANSPORT_TEST_OUTPUT=build/disk-init-fault-publish-transport \
    DISK_INIT_FAULT_PUBLISH_BINDING_TEST_OUTPUT=build/disk-init-fault-publish-binding \
    DISK_INIT_FAULT_STACK_TEST_OUTPUT=build/disk-init-fault-stack-host \
    VFS_FRAME_BRIDGE_TEST_OUTPUT=build/vfs-frame-bridge-host \
    DISK_INIT_RUNTIME_CACHE_TEST_OUTPUT=build/disk-init-runtime-cache-test \
    DISK_INIT_RUNTIME_TEST_OUTPUT=build/disk-init-runtime-guest \
    DISK_INIT_RUNTIME_READONLY_OUTPUT=build/disk-init-runtime-readonly-guest \
    DISK_INIT_USER_CONTEXT_TEST_OUTPUT=build/disk-init-user-context-host \
    DISK_INIT_ELF_LAYOUT_TEST_OUTPUT=build/disk-init-elf-layout-host \
    DISK_INIT_START_STACK_TEST_OUTPUT=build/disk-init-start-stack-host \
    DISK_INIT_PROCESS_TEST_OUTPUT=build/disk-init-process-guest \
    DISK_INIT_STOP_PATHS_TEST_OUTPUT=build/disk-init-stop-paths
}
run_runtime_make test-disk-init-runtime-cache
# Bind the cache qualification and every reader to one published revision.
readlink build/disk-init-runtime/current > build/disk-init-runtime-cache-test/ci-current-before.txt
sha256sum build/disk-init-runtime/report.json build/disk-init-runtime/kernel-multiboot.elf build/disk-init-runtime/kernel.elf > build/disk-init-runtime-cache-test/ci-runtime-before.sha256
# GNU make joins every remaining goal and propagates any failure.
run_runtime_make --jobs=2 --output-sync=target --keep-going test-native-disk-init-boot-observe test-disk-init-boot-observe-binding test-native-disk-init-paging-activate test-disk-init-paging-activate-binding test-native-disk-init-activation-start test-disk-init-activation-start-binding test-native-disk-init-stop-start test-disk-init-stop-start-binding test-native-disk-init-boot-progress test-disk-init-boot-progress-binding test-native-disk-init-storage-prepare test-disk-init-storage-prepare-binding test-native-disk-init-callback-finish test-disk-init-callback-finish-binding test-native-disk-init-callback-observe test-disk-init-callback-observe-transport test-disk-init-callback-observe-binding test-native-disk-init-exit-publish test-disk-init-exit-publish-transport test-disk-init-exit-publish-binding test-disk-init-syscall-exit-stack test-native-disk-init-fault-publish test-disk-init-fault-publish-transport test-disk-init-fault-publish-binding test-disk-init-fault-stack test-disk-init-paging-start-binding test-native-disk-init-paging-start test-disk-init-anon-start-binding test-native-disk-init-anon-start test-disk-init-pages-start-binding test-disk-init-context-start-binding test-disk-init-stack-start-binding test-disk-init-resource-layout test-disk-init-arena-entry test-disk-init-boot-stack test-native-disk-init-exec-fetch test-native-disk-init-exec-prepare test-native-disk-init-exec-start test-disk-init-exec-start-binding test-disk-init-exec-fetch-runtime test-native-disk-boot-memory test-native-disk-init-user-paging test-native-disk-init-descriptors test-native-disk-init-elf-pages test-native-disk-init-user-context test-native-disk-init-elf-layout test-native-disk-init-start-stack test-native-vfs-fstat test-native-vfs-frame-bridge test-disk-init-runtime test-disk-init-runtime-readonly test-disk-init-process test-disk-init-cr3-refusal test-disk-init-stop-paths test-disk-init-timer test-native-disk-init-pmm test-native-disk-init-memory-admit test-disk-init-memory-admit-binding test-native-disk-init-memory-start test-disk-init-memory-start-binding test-native-disk-init-user-memory-claim test-disk-init-pmm-runtime test-disk-init-loader-alias-retire-reference test-disk-init-loader-alias-retire-refusal test-native-disk-init-anon-model test-native-disk-init-anon-ownership test-native-disk-init-anon-coordinator test-native-disk-init-anon-zero-readers test-disk-init-anon-runtime test-disk-init-mprotect-runtime test-disk-init-mprotect-faults test-native-disk-init-usercopy-plan test-native-vfs-path-stat test-native-vfs-newfstatat test-disk-init-path-stat-runtime test-disk-init-newfstatat-runtime test-disk-init-usercopy-runtime test-disk-init-owned-fstat-runtime test-disk-init-owned-pio-runtime test-disk-init-owned-stat-runtime test-disk-init-owned-stat-metadata test-disk-init-owned-path-caller test-disk-init-owned-path-runtime test-disk-init-owned-open-caller test-disk-init-owned-open-runtime test-disk-init-owned-iovec-caller test-disk-init-owned-iovec-runtime test-disk-init-owned-piov-caller test-disk-init-owned-piov-runtime test-disk-init-owned-piov2-caller test-disk-init-owned-piov2-runtime test-disk-init-owned-fionread-caller test-disk-init-owned-fionread-runtime test-disk-init-ioctl-cloexec-caller test-disk-init-ioctl-cloexec-runtime test-native-disk-init-tls-user-snapshot test-disk-init-tls-frame-binding test-disk-init-tls-set-runtime test-native-disk-init-tls-get-copyout test-disk-init-tls-get-binding test-disk-init-tls-get-runtime
readlink build/disk-init-runtime/current > build/disk-init-runtime-cache-test/ci-current-after.txt
cmp build/disk-init-runtime-cache-test/ci-current-before.txt build/disk-init-runtime-cache-test/ci-current-after.txt
sha256sum --check --strict build/disk-init-runtime-cache-test/ci-runtime-before.sha256 > build/disk-init-runtime-cache-test/ci-runtime-after-check.log
