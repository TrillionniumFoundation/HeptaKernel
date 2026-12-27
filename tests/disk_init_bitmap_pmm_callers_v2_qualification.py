#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently require the complete fixed caller source/artifact inventories."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_disk_init_bitmap_pmm_callers_v2_native as runtime
support = runtime.support

EXPECTED_SOURCES = [
  "compatibility/disk-boot-memory-abi.json",
  "compatibility/disk-init-anon-privileged-abi.json",
  "compatibility/disk-init-arena-anon-privileged-abi.json",
  "compatibility/disk-init-bitmap-pmm-callers-v2.json",
  "compatibility/disk-init-boot-stack-abi.json",
  "compatibility/disk-init-pmm-abi.json",
  "compatibility/disk-init-resource-layout-abi.json",
  "compatibility/hia-irq-user-toolchain-lock.json",
  "compatibility/hia-kernel-rf-toolchain-lock.json",
  "compatibility/hia-kernel-toolchain-lock.json",
  "compatibility/hia-kernel-views-toolchain-lock.json",
  "compatibility/hia-link-disjoint-toolchain-lock.json",
  "compatibility/hia-link-scalar-toolchain-lock.json",
  "compatibility/hia-link-subviews-toolchain-lock.json",
  "compatibility/hia-link-views-toolchain-lock.json",
  "compatibility/hia-pf-user-toolchain-lock.json",
  "compatibility/hia-syscall-capture-toolchain-lock.json",
  "compatibility/hia-toolchain-lock.json",
  "compatibility/hia-user-frame-toolchain-lock.json",
  "compatibility/hia-user-views-toolchain-lock.json",
  "compatibility/hia-usercopy-toolchain-lock.json",
  "compatibility/hia-view-prelink24-lock.json",
  "compatibility/hia-view-prelink32-lock.json",
  "compatibility/hia-vm-views-toolchain-lock.json",
  "compatibility/qemu-pf-rsvd-toolchain-lock.json",
  "src/disk_boot_memory.hepta",
  "src/disk_init_anon_coordinator.hepta",
  "src/disk_init_anon_coordinator_linux_bitmap_v2.hepta",
  "src/disk_init_anon_publish.hepta",
  "src/disk_init_anon_zero.hepta",
  "src/disk_init_arena_anon_publish.hepta",
  "src/disk_init_arena_anon_zero.hepta",
  "src/disk_init_arena_pmm.hepta",
  "src/disk_init_arena_pmm_linux_bitmap_v2.hepta",
  "src/disk_init_descriptor_tables.hepta",
  "src/disk_init_loader_alias_retire.hepta",
  "src/disk_init_memory_start.hepta",
  "src/disk_init_pmm.hepta",
  "src/disk_init_syscall_gs.hepta",
  "src/disk_init_syscall_setup.hepta",
  "src/disk_init_timer_irq.hepta",
  "src/disk_init_timer_start.hepta",
  "src/disk_init_user_context.hepta",
  "src/disk_init_user_memory_claim.hepta",
  "src/disk_init_user_memory_claim_linux_bitmap_v2.hepta",
  "src/disk_init_user_paging.hepta",
  "src/disk_init_usercopy_plan.hepta",
  "src/disk_init_usercopy_transfer.hepta",
  "src/disk_init_virtio_blk_access.hepta",
  "src/disk_init_virtio_blk_snapshot.hepta",
  "src/disk_init_vm_frame.hepta",
  "src/hia_view_prelink.hepta",
  "src/hia_view_prelink24.hepta",
  "src/hia_view_prelink32.hepta",
  "src/pmm_contiguous_linux_bitmap_v2.hepta",
  "src/pmm_multi_arena.hepta",
  "src/pmm_multi_arena_linux_bitmap_adapter_v1.hepta",
  "src/pmm_multi_init.hepta",
  "src/x86_syscall_setup.hepta",
  "src/x86_vfs_syscall_gs.hepta",
  "src/x86_virtio_blk_legacy_access.hepta",
  "src/x86_virtio_blk_snapshot.hepta",
  "tests/audit_vfs_io_error_order.py",
  "tests/build_guest_fcntl.py",
  "tests/build_guest_pwrite.py",
  "tests/disk_init_activation_support.py",
  "tests/disk_init_anon_coordinator_build_support.py",
  "tests/disk_init_anon_model_build_support.py",
  "tests/disk_init_anon_ownership_build_support.py",
  "tests/disk_init_anon_privileged_build_support.py",
  "tests/disk_init_bitmap_pmm_callers_v2_native_support.py",
  "tests/disk_init_elf_pages_support.py",
  "tests/disk_init_exec_fetch_build_support.py",
  "tests/disk_init_exec_prepare_build_support.py",
  "tests/disk_init_exec_prepare_runtime_build_support.py",
  "tests/disk_init_loader_alias_retire_build_support.py",
  "tests/disk_init_memory_build_support.py",
  "tests/disk_init_memory_start_build_support.py",
  "tests/disk_init_pmm_build_support.py",
  "tests/disk_init_rwf_providers_build_support.py",
  "tests/disk_init_timer_build_support.py",
  "tests/disk_init_user_context_support.py",
  "tests/disk_init_user_memory_claim_build_support.py",
  "tests/disk_init_usercopy_frame_build_support.py",
  "tests/disk_init_usercopy_plan_build_support.py",
  "tests/disk_init_usercopy_providers_build_support.py",
  "tests/disk_init_usercopy_runtime_build_support.py",
  "tests/disk_init_usercopy_transfer_build_support.py",
  "tests/disk_init_vm_frame_build_support.py",
  "tests/disk_init_vm_runtime_build_support.py",
  "tests/ext2_exec_support.py",
  "tests/ext2_fixture_support.py",
  "tests/ext2_vfs_bridge_build_support.py",
  "tests/ext2_vfs_disk_exec_build_support.py",
  "tests/ext2_vfs_syscall_build_support.py",
  "tests/ext2_virtio_support.py",
  "tests/hia_link_disjoint_support.py",
  "tests/hia_link_scalar_support.py",
  "tests/hia_link_subviews_support.py",
  "tests/hia_link_views_support.py",
  "tests/hia_primitives_native.py",
  "tests/linux_io_matrix_reference.py",
  "tests/linux_shmem_exec_reference.py",
  "tests/linux_vfs_exec_reference.py",
  "tests/test_disk_init_bitmap_pmm_callers_v2_native.py",
  "tests/test_disk_init_memory_start.py",
  "tests/test_disk_init_pmm.py",
  "tests/test_disk_init_pmm_reference.py",
  "tests/test_disk_init_user_memory_claim.py",
  "tests/test_disk_init_user_memory_claim_reference.py",
  "tests/test_elf64_load_segments.py",
  "tests/test_guest_io_native.py",
  "tests/test_guest_open_native.py",
  "tests/test_guest_open_otrunc_native.py",
  "tests/test_guest_open_pio_native.py",
  "tests/test_guest_open_replace_native.py",
  "tests/test_guest_open_seek_native.py",
  "tests/test_guest_open_truncate_native.py",
  "tests/test_guest_pio_native.py",
  "tests/test_hia_link_scalar.py",
  "tests/test_hia_user_views.py",
  "tests/test_hia_vm_views.py",
  "tests/test_pmm_multi_arena.py",
  "tests/test_pmm_multi_init.py",
  "tests/test_x86_vfs_exec_io_syscalls.py",
  "tests/test_x86_vfs_fcntl_syscalls.py",
  "tests/test_x86_vfs_io_syscalls.py",
  "tests/test_x86_vfs_open_syscalls.py",
  "tests/test_x86_vfs_read_preflight.py",
  "tests/test_x86_vfs_read_stage.py",
  "tests/test_x86_vfs_scalar_syscalls.py",
  "tests/test_x86_vfs_syscall_frame.py",
  "tests/test_x86_vfs_truncate_syscalls.py",
  "tests/test_x86_vfs_write_commit.py",
  "tests/test_x86_vfs_write_preflight.py",
  "tests/test_x86_vfs_write_user.py",
  "tests/usercopy_vfs_support.py",
  "tests/vfs_close_range_support.py",
  "tests/vfs_dense_seek_syscall_support.py",
  "tests/vfs_dupfd_model.py",
  "tests/vfs_dupfd_query_support.py",
  "tests/vfs_dupfd_syscall_support.py",
  "tests/vfs_exec_io_syscall_support.py",
  "tests/vfs_exec_pio_syscall_support.py",
  "tests/vfs_fcntl_syscall_support.py",
  "tests/vfs_fionread_support.py",
  "tests/vfs_fstat_support.py",
  "tests/vfs_getcwd_support.py",
  "tests/vfs_io_syscall_support.py",
  "tests/vfs_lifecycle_syscall_support.py",
  "tests/vfs_linked_io_support.py",
  "tests/vfs_newfstatat_support.py",
  "tests/vfs_open_syscall_support.py",
  "tests/vfs_path_stat_support.py",
  "tests/vfs_pio_preflight_support.py",
  "tests/vfs_read_preflight_support.py",
  "tests/vfs_read_stage_support.py",
  "tests/vfs_replace_syscall_support.py",
  "tests/vfs_scalar_syscall_support.py",
  "tests/vfs_status_flags_support.py",
  "tests/vfs_truncate_syscall_support.py",
  "tests/vfs_unified_dispatch_support.py",
  "tests/vfs_write_commit_support.py",
  "tests/vfs_write_preflight_support.py",
  "tests/virtio_blk_legacy_support.py",
  "tools/author_disk_init_bitmap_pmm_callers_v2.py",
  "tools/author_disk_init_exec_fetch.py",
  "tools/author_disk_init_owned_iovec.py",
  "tools/author_disk_init_owned_piov2.py",
  "tools/author_disk_init_pio.py",
  "tools/author_disk_init_usercopy_frame.py",
  "tools/author_disk_init_usercopy_plan.py",
  "tools/author_disk_init_usercopy_transfer.py",
  "tools/author_disk_init_vm_frame.py",
  "tools/author_hia_scalar_prelink.py",
  "tools/author_hia_view_prelink.py",
  "tools/author_hia_view_prelink24.py",
  "tools/author_hia_view_prelink32.py",
  "tools/author_pmm_multi_arena_linux_bitmap_adapter_v1.py",
  "tools/author_vfs_frame_getcwd.py",
  "tools/author_vfs_frame_newfstatat.py",
  "tools/author_vfs_frame_path_stat.py",
  "tools/author_x86_vfs_getcwd.py",
  "tools/author_x86_vfs_newfstatat.py",
  "tools/author_x86_vfs_path_stat.py",
  "tools/bootstrap_hia_irq_user.py",
  "tools/bootstrap_hia_kernel.py",
  "tools/bootstrap_hia_link_disjoint.py",
  "tools/bootstrap_hia_link_scalar.py",
  "tools/bootstrap_hia_link_subviews.py",
  "tools/bootstrap_hia_link_views.py",
  "tools/bootstrap_hia_syscall_capture.py",
  "tools/bootstrap_hia_user_frame.py",
  "tools/bootstrap_hia_user_views.py",
  "tools/bootstrap_hia_vm_views.py",
  "tools/build_hia_linux_vfs_dispatch.py",
  "tools/build_hia_vfs_iovec.py",
  "tools/build_hia_vfs_linked_io.py",
  "tools/build_hia_vfs_preadv.py",
  "tools/build_hia_vfs_preadv2.py",
  "tools/build_hia_vfs_read_stage.py",
  "tools/build_hia_vfs_write_user.py",
  "tools/build_hia_virtio_snapshot.py",
  "tools/build_linux_shmem_reference.py",
  "tools/check_stack_unsigned_core_arithmetic.py",
  "tools/disk_init_resource_layout.py",
  "tools/hia_link_disjoint_overlay.py",
  "tools/hia_link_scalar_overlay.py",
  "tools/hia_link_subviews_overlay.py",
  "tools/hia_link_views_overlay.py",
  "tools/hia_object_snapshot.py",
  "tools/hia_ordinary_elf.py",
  "tools/hia_user_views_overlay.py",
  "tools/hia_view_prelink24.py",
  "tools/hia_view_prelink32.py",
  "tools/hia_vm_views_overlay.py",
  "tools/userviews_contract.py",
  "tools/vm_views_contract.py"
]
EXPECTED_OBJECTS = ["adapter", "bad-seed", "discover", "leaf", "memory-start", "new-boot", "new-boot-helper", "new-claim", "new-claim-helper", "old-boot", "old-boot-helper", "old-claim", "old-claim-helper", "old-pages"]
EXPECTED_GRAPHS = {
  "old": [
    "memory-start",
    "old-boot",
    "old-claim",
    "discover",
    "old-pages"
  ],
  "new": [
    "memory-start",
    "new-boot",
    "new-claim",
    "discover",
    "adapter",
    "leaf"
  ],
  "old-helper": [
    "old-boot-helper",
    "old-claim-helper",
    "discover",
    "old-pages"
  ],
  "new-helper": [
    "new-boot-helper",
    "new-claim-helper",
    "discover",
    "adapter",
    "leaf"
  ],
  "bad-seed": [
    "bad-seed",
    "adapter",
    "leaf"
  ]
}


def manifests(built):
    output = Path(built['output'])
    assert set(built['source_inputs']) == set(EXPECTED_SOURCES)
    assert set(built['objects']) == set(EXPECTED_OBJECTS)
    assert set(built['graphs']) == set(EXPECTED_GRAPHS)
    assert set(support.OBJECT_NAMES) == set(EXPECTED_OBJECTS)
    assert support.canonical(support.GRAPHS) == support.canonical(EXPECTED_GRAPHS)
    wanted = support.required_artifacts(EXPECTED_SOURCES)
    assert len(wanted) == 418 and set(built['artifacts']) == wanted
    for name in EXPECTED_SOURCES:
        support.bound_identity(ROOT / name, built['source_inputs'][name])
        assert (output / 'inputs' / name).read_bytes() == (ROOT / name).read_bytes()
    for name in sorted(wanted):
        support.bound_identity(output / name, built['artifacts'][name])
    for name, keys in EXPECTED_GRAPHS.items():
        row = built['graphs'][name]
        assert set(row) == {'objects', 'library', 'prelink', 'bindings', 'stack'}
        paths = {key: output / 'objects' / (key + '.o') for key in keys}
        assert row['objects'] == {key: support.identity(path) for key, path in paths.items()}
        support.verify_gate(output / name, paths, row)


def qualify(output):
    runtime.forbid_execution()
    built = support.read_json((output / 'build/report.json').read_bytes())
    manifests(built)
    baseline = runtime.replay(output)
    controls = []
    def reject(label, candidate):
        try:
            manifests(candidate)
        except (AssertionError, ValueError, TypeError, KeyError, FileNotFoundError):
            controls.append(dict(name=label, status='REFUSED'))
        else:
            raise AssertionError('Incomplete fixed manifest accepted: ' + label)
    for field in ('source_inputs', 'artifacts'):
        first, second = list(built[field])[:2]
        changed = copy.deepcopy(built); changed[field] = {}
        reject(field + '-cleared', changed)
        changed = copy.deepcopy(built); changed[field].pop(first)
        reject(field + '-one-deleted', changed)
        changed = copy.deepcopy(built); changed[field]['foreign'] = changed[field][first]
        reject(field + '-foreign-key', changed)
        changed = copy.deepcopy(built); changed[field][first]['path'] = changed[field][second]['path']
        reject(field + '-key-path-mismatch', changed)
    for name in EXPECTED_GRAPHS:
        changed = copy.deepcopy(built); changed['graphs'][name]['prelink'] = {}
        reject(name + '-missing-prelink', changed)
        changed = copy.deepcopy(built)
        for member in support.GATE_FILES:
            changed['artifacts'].pop(name + '/' + member)
        changed['graphs'][name]['prelink'] = {}
        reject(name + '-deleted-gate-artifacts-and-receipt', changed)
    manifests(built)
    return dict(schema='heptakernel.disk-init-bitmap-pmm-callers-qualification.v2', status='PASS',
                report=support.identity(output / 'report.json'), build_report=support.identity(output / 'build/report.json'),
                qualifier=support.identity(__file__), baseline=baseline, fixed_source_inputs=218,
                fixed_build_artifacts=418, fixed_graphs=5, refusal_count=len(controls), controls=controls,
                new_subject_calls=0, new_subject_compiles=0, new_guest_boots=0,
                default_runtime_installed=False, full_linux_acceptance='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--saved', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(); result = qualify(args.saved.resolve())
    if args.output:
        support.save(args.output, result)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
