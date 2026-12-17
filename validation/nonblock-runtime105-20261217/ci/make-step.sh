set -eu
run_nonblock_make() {
  make "$@" \
    PYTHON=python3 \
    HEPTA_COMPILER=build/ext2-syscall-core-compiler/native-compiler \
    HEPTA_KERNEL_COMPILER_DIR=build/ext2-syscall-kernel-compiler \
    HEPTA_LINK_VIEWS_COMPILER_DIR=build/ext2-syscall-views-compiler \
    HEPTA_LINK_SUBVIEWS_COMPILER_DIR=build/ext2-syscall-subviews-compiler \
    HEPTA_LINK_DISJOINT_COMPILER_DIR=build/ext2-syscall-disjoint-compiler \
    HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=build/ext2-syscall-capture-compiler \
    HEPTA_USER_FRAME_COMPILER_DIR=build/ext2-syscall-frame-compiler \
    HEPTA_IRQ_USER_COMPILER_DIR=build/ext2-syscall-irq-compiler \
    HEPTA_VM_VIEWS_COMPILER_DIR=build/ext2-syscall-vm-views-compiler \
    HEPTA_USER_VIEWS_COMPILER_DIR=build/ext2-syscall-user-views-compiler \
    HEPTA_ANONCALL_COMPILER_DIR=build/ext2-syscall-anoncall-compiler \
    HEPTA_BOOTCALL_COMPILER_DIR=build/ext2-syscall-bootcall-compiler \
    HEPTA_TLS_SNAPSHOT_COMPILER=build/ext2-syscall-tls-producers/snapshot-compiler \
    HEPTA_KERNEL_TLS_COMPILER_REPORT=build/ext2-syscall-tls-producers/kernel-tls/producer/report.json \
    HEPTA_TLSCALL_COMPILER_DIR=build/ext2-syscall-tls-producers/tlscall \
    QEMU=/usr/bin/qemu-system-x86_64 \
    QEMU_BINARY=/usr/bin/qemu-system-x86_64 \
    DISK_INIT_NONBLOCK_REFERENCE_KERNEL_BUILD=build/nonblock-pinned-linux \
    DISK_INIT_NONBLOCK_LINUX_REFERENCE_OUTPUT=build/linux-ofd-nonblock-reference105 \
    DISK_INIT_NONBLOCK_LINUX_REFERENCE=build/linux-ofd-nonblock-reference105/report.json \
    DISK_INIT_NONBLOCK_RUNTIME_OUTPUT=build/disk-init-nonblock-runtime105 \
    DISK_INIT_NONBLOCK_BINDING_TEST_OUTPUT=build/disk-init-nonblock-runtime105-binding \
    DISK_INIT_NONBLOCK_TRANSPORT_TEST_OUTPUT=build/disk-init-nonblock-runtime105-transport \
    DISK_INIT_NONBLOCK_GUEST_TEST_OUTPUT=build/disk-init-nonblock-runtime105-guest
}
python3 -B tools/prepare_linux_shmem_reference.py --output build/nonblock-pinned-linux
run_nonblock_make test-disk-init-nonblock-linux-reference
run_nonblock_make disk-init-nonblock-runtime
mkdir -p build/nonblock-runtime-ci
readlink build/disk-init-nonblock-runtime105/current > build/nonblock-runtime-ci/current-before.txt
sha256sum build/disk-init-nonblock-runtime105/report.json build/disk-init-nonblock-runtime105/kernel-multiboot.elf build/disk-init-nonblock-runtime105/kernel.elf > build/nonblock-runtime-ci/runtime-before.sha256
run_nonblock_make --jobs=2 --output-sync=target --keep-going test-disk-init-nonblock-qualification
readlink build/disk-init-nonblock-runtime105/current > build/nonblock-runtime-ci/current-after.txt
cmp build/nonblock-runtime-ci/current-before.txt build/nonblock-runtime-ci/current-after.txt
sha256sum --check --strict build/nonblock-runtime-ci/runtime-before.sha256 > build/nonblock-runtime-ci/runtime-after-check.log
