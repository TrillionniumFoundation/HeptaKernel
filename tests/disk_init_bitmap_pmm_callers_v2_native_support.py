#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind real old/new disk-init caller closures and their complete stack paths."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Caller qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_disk_init_bitmap_pmm_callers_v2 as author
import disk_init_pmm_build_support as original
import hia_primitives_native as native
import hia_ordinary_elf
from hia_object_snapshot import sealed_objects, verify_originals
from hia_link_scalar_support import elf, gate_call
from hia_link_views_support import abi_records, bundle

SCHEMA = 'heptakernel.disk-init-bitmap-pmm-callers-native-build.v2'
SOURCE_FILES = {
    'memory-start': 'src/disk_init_memory_start.hepta',
    'discover': 'src/pmm_multi_init.hepta', 'old-pages': 'src/pmm_multi_arena.hepta',
    'old-boot': 'src/disk_init_arena_pmm.hepta', 'old-claim': 'src/disk_init_user_memory_claim.hepta',
    'new-boot': 'src/disk_init_arena_pmm_linux_bitmap_v2.hepta',
    'new-claim': 'src/disk_init_user_memory_claim_linux_bitmap_v2.hepta',
    'adapter': 'src/pmm_multi_arena_linux_bitmap_adapter_v1.hepta',
    'leaf': 'src/pmm_contiguous_linux_bitmap_v2.hepta',
    'bad-seed': 'src/disk_init_user_memory_claim_linux_bitmap_v2.hepta',
    'old-boot-helper': 'src/disk_init_arena_pmm.hepta',
    'old-claim-helper': 'src/disk_init_user_memory_claim.hepta',
    'new-boot-helper': 'src/disk_init_arena_pmm_linux_bitmap_v2.hepta',
    'new-claim-helper': 'src/disk_init_user_memory_claim_linux_bitmap_v2.hepta',
}
OBJECT_NAMES = tuple(SOURCE_FILES)
GRAPHS = {
    'old': ('memory-start', 'old-boot', 'old-claim', 'discover', 'old-pages'),
    'new': ('memory-start', 'new-boot', 'new-claim', 'discover', 'adapter', 'leaf'),
    'old-helper': ('old-boot-helper', 'old-claim-helper', 'discover', 'old-pages'),
    'new-helper': ('new-boot-helper', 'new-claim-helper', 'discover', 'adapter', 'leaf'),
    'bad-seed': ('bad-seed', 'adapter', 'leaf'),
}
PUBLIC = {
    'memory-start': 'native_disk_init_memory_start',
    'discover': 'native_disk_init_pmm_discover', 'old-pages': 'native_disk_init_pmm_pages',
    'old-boot': 'native_disk_init_pmm', 'new-boot': 'native_disk_init_pmm',
    'old-claim': 'native_disk_init_user_memory_claim', 'new-claim': 'native_disk_init_user_memory_claim',
    'bad-seed': 'native_disk_init_user_memory_claim',
    'adapter': 'native_disk_init_pmm_pages_linux_bitmap_v2', 'leaf': 'pmm_contiguous',
    'old-boot-helper': 'native_disk_init_pmm', 'new-boot-helper': 'native_disk_init_pmm',
    'old-claim-helper': 'native_disk_init_user_memory_claim',
    'new-claim-helper': 'native_disk_init_user_memory_claim',
}
IMPORTS = {
    'memory-start': ('native_disk_init_pmm', 'native_disk_init_user_memory_claim'),
    'discover': (), 'old-pages': (), 'leaf': (),
    'old-boot': ('native_disk_init_pmm_discover', 'native_disk_init_pmm_pages'),
    'new-boot': ('native_disk_init_pmm_discover', 'native_disk_init_pmm_pages_linux_bitmap_v2'),
    'old-claim': ('native_disk_init_pmm_pages',),
    'new-claim': ('native_disk_init_pmm_pages_linux_bitmap_v2',),
    'bad-seed': ('native_disk_init_pmm_pages_linux_bitmap_v2',), 'adapter': ('pmm_contiguous',),
}
for _name in ('old-boot', 'old-claim', 'new-boot', 'new-claim'):
    IMPORTS[_name + '-helper'] = IMPORTS[_name]
U64_EXPORTS = {'native_disk_init_memory_start', 'native_disk_init_pmm', 'native_disk_init_user_memory_claim'}
GATE_FILES = frozenset(('gate.hepta', 'gate.o', 'gate.so', 'gate.stdout', 'gate.stderr',
                        'bundle.bin', 'gate-output.bin', 'gate-workspace.bin'))
GRAPH_FILES = GATE_FILES | {'subject.so', 'link.json', 'link.stdout', 'link.stderr'}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def bound_identity(path, value):
    assert type(value) is dict and set(value) == {'path', 'bytes', 'sha256'}
    assert type(value['bytes']) is int and value['bytes'] >= 0
    assert type(value['path']) is str and type(value['sha256']) is str
    assert identity(path) == value


def read_json(raw):
    def pairs(items):
        value = {}
        for key, child in items:
            assert key not in value, ('duplicate JSON key', key)
            value[key] = child
        return value
    def constant(value):
        raise ValueError('Non-finite JSON value: ' + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def caller_binding():
    rows = []
    for spec in author.PARENTS:
        path, raw, contract = author.generate(spec)
        assert path.read_bytes() == raw
        rows.append(contract)
    expected = dict(schema='heptakernel.disk-init-bitmap-pmm-callers.v2', callers=rows,
                    default_runtime_installed=False, full_linux_acceptance='HOLD')
    assert read_json((ROOT / 'compatibility/disk-init-bitmap-pmm-callers-v2.json').read_bytes()) == expected
    return expected


def source_bytes(name):
    if name in ('discover', 'old-pages'):
        return original.adapted_source('discover' if name == 'discover' else 'pages')
    raw = (ROOT / SOURCE_FILES[name]).read_bytes()
    if name.endswith('-helper') or name == 'bad-seed':
        helper = 'pmm_count_call' if '-boot' in name else 'um_call'
        declaration = ('exports(' + PUBLIC[name] + ')\n').encode()
        addition = ('exports(' + PUBLIC[name] + ',' + helper + ')\n').encode()
        assert raw.count(declaration) == 1
        raw = raw.replace(declaration, addition)
    if name == 'bad-seed':
        before = b'  adapter_seed_result:u64 = call(work) {"function":"um_call_adapter_seed"}\n'
        after = b'  adapter_seed_result:u64 = const() {"value":0}\n'
        assert raw.count(before) == 1
        raw = raw.replace(before, after)
    return raw


def public_names(name):
    result = [PUBLIC[name]]
    if name.endswith('-helper') or name == 'bad-seed':
        result.append('pmm_count_call' if '-boot' in name else 'um_call')
    return result


# Fixed dependencies include the transitive fixture and model imports. Extra
# files in a full checkout and missing required files must not change this set.
REQUIRED_SOURCE_FILES = (
    'compatibility/disk-boot-memory-abi.json',
    'compatibility/disk-init-anon-privileged-abi.json',
    'compatibility/disk-init-arena-anon-privileged-abi.json',
    'compatibility/disk-init-bitmap-pmm-callers-v2.json',
    'compatibility/disk-init-boot-stack-abi.json',
    'compatibility/disk-init-pmm-abi.json',
    'compatibility/disk-init-resource-layout-abi.json',
    'compatibility/hia-irq-user-toolchain-lock.json',
    'compatibility/hia-kernel-rf-toolchain-lock.json',
    'compatibility/hia-kernel-toolchain-lock.json',
    'compatibility/hia-kernel-views-toolchain-lock.json',
    'compatibility/hia-link-disjoint-toolchain-lock.json',
    'compatibility/hia-link-scalar-toolchain-lock.json',
    'compatibility/hia-link-subviews-toolchain-lock.json',
    'compatibility/hia-link-views-toolchain-lock.json',
    'compatibility/hia-pf-user-toolchain-lock.json',
    'compatibility/hia-syscall-capture-toolchain-lock.json',
    'compatibility/hia-toolchain-lock.json',
    'compatibility/hia-user-frame-toolchain-lock.json',
    'compatibility/hia-user-views-toolchain-lock.json',
    'compatibility/hia-usercopy-toolchain-lock.json',
    'compatibility/hia-view-prelink24-lock.json',
    'compatibility/hia-view-prelink32-lock.json',
    'compatibility/hia-vm-views-toolchain-lock.json',
    'compatibility/qemu-pf-rsvd-toolchain-lock.json',
    'src/disk_boot_memory.hepta',
    'src/disk_init_anon_coordinator.hepta',
    'src/disk_init_anon_coordinator_linux_bitmap_v2.hepta',
    'src/disk_init_anon_publish.hepta',
    'src/disk_init_anon_zero.hepta',
    'src/disk_init_arena_anon_publish.hepta',
    'src/disk_init_arena_anon_zero.hepta',
    'src/disk_init_arena_pmm.hepta',
    'src/disk_init_arena_pmm_linux_bitmap_v2.hepta',
    'src/disk_init_descriptor_tables.hepta',
    'src/disk_init_loader_alias_retire.hepta',
    'src/disk_init_memory_start.hepta',
    'src/disk_init_pmm.hepta',
    'src/disk_init_syscall_gs.hepta',
    'src/disk_init_syscall_setup.hepta',
    'src/disk_init_timer_irq.hepta',
    'src/disk_init_timer_start.hepta',
    'src/disk_init_user_context.hepta',
    'src/disk_init_user_memory_claim.hepta',
    'src/disk_init_user_memory_claim_linux_bitmap_v2.hepta',
    'src/disk_init_user_paging.hepta',
    'src/disk_init_usercopy_plan.hepta',
    'src/disk_init_usercopy_transfer.hepta',
    'src/disk_init_virtio_blk_access.hepta',
    'src/disk_init_virtio_blk_snapshot.hepta',
    'src/disk_init_vm_frame.hepta',
    'src/hia_view_prelink.hepta',
    'src/hia_view_prelink24.hepta',
    'src/hia_view_prelink32.hepta',
    'src/pmm_contiguous_linux_bitmap_v2.hepta',
    'src/pmm_multi_arena.hepta',
    'src/pmm_multi_arena_linux_bitmap_adapter_v1.hepta',
    'src/pmm_multi_init.hepta',
    'src/x86_syscall_setup.hepta',
    'src/x86_vfs_syscall_gs.hepta',
    'src/x86_virtio_blk_legacy_access.hepta',
    'src/x86_virtio_blk_snapshot.hepta',
    'tests/audit_vfs_io_error_order.py',
    'tests/build_guest_fcntl.py',
    'tests/build_guest_pwrite.py',
    'tests/disk_init_activation_support.py',
    'tests/disk_init_anon_coordinator_build_support.py',
    'tests/disk_init_anon_model_build_support.py',
    'tests/disk_init_anon_ownership_build_support.py',
    'tests/disk_init_anon_privileged_build_support.py',
    'tests/disk_init_bitmap_pmm_callers_v2_native_support.py',
    'tests/disk_init_elf_pages_support.py',
    'tests/disk_init_exec_fetch_build_support.py',
    'tests/disk_init_exec_prepare_build_support.py',
    'tests/disk_init_exec_prepare_runtime_build_support.py',
    'tests/disk_init_loader_alias_retire_build_support.py',
    'tests/disk_init_memory_build_support.py',
    'tests/disk_init_memory_start_build_support.py',
    'tests/disk_init_pmm_build_support.py',
    'tests/disk_init_rwf_providers_build_support.py',
    'tests/disk_init_timer_build_support.py',
    'tests/disk_init_user_context_support.py',
    'tests/disk_init_user_memory_claim_build_support.py',
    'tests/disk_init_usercopy_frame_build_support.py',
    'tests/disk_init_usercopy_plan_build_support.py',
    'tests/disk_init_usercopy_providers_build_support.py',
    'tests/disk_init_usercopy_runtime_build_support.py',
    'tests/disk_init_usercopy_transfer_build_support.py',
    'tests/disk_init_vm_frame_build_support.py',
    'tests/disk_init_vm_runtime_build_support.py',
    'tests/ext2_exec_support.py',
    'tests/ext2_fixture_support.py',
    'tests/ext2_vfs_bridge_build_support.py',
    'tests/ext2_vfs_disk_exec_build_support.py',
    'tests/ext2_vfs_syscall_build_support.py',
    'tests/ext2_virtio_support.py',
    'tests/hia_link_disjoint_support.py',
    'tests/hia_link_scalar_support.py',
    'tests/hia_link_subviews_support.py',
    'tests/hia_link_views_support.py',
    'tests/hia_primitives_native.py',
    'tests/linux_io_matrix_reference.py',
    'tests/linux_shmem_exec_reference.py',
    'tests/linux_vfs_exec_reference.py',
    'tests/test_disk_init_bitmap_pmm_callers_v2_native.py',
    'tests/test_disk_init_memory_start.py',
    'tests/test_disk_init_pmm.py',
    'tests/test_disk_init_pmm_reference.py',
    'tests/test_disk_init_user_memory_claim.py',
    'tests/test_disk_init_user_memory_claim_reference.py',
    'tests/test_elf64_load_segments.py',
    'tests/test_guest_io_native.py',
    'tests/test_guest_open_native.py',
    'tests/test_guest_open_otrunc_native.py',
    'tests/test_guest_open_pio_native.py',
    'tests/test_guest_open_replace_native.py',
    'tests/test_guest_open_seek_native.py',
    'tests/test_guest_open_truncate_native.py',
    'tests/test_guest_pio_native.py',
    'tests/test_hia_link_scalar.py',
    'tests/test_hia_user_views.py',
    'tests/test_hia_vm_views.py',
    'tests/test_pmm_multi_arena.py',
    'tests/test_pmm_multi_init.py',
    'tests/test_x86_vfs_exec_io_syscalls.py',
    'tests/test_x86_vfs_fcntl_syscalls.py',
    'tests/test_x86_vfs_io_syscalls.py',
    'tests/test_x86_vfs_open_syscalls.py',
    'tests/test_x86_vfs_read_preflight.py',
    'tests/test_x86_vfs_read_stage.py',
    'tests/test_x86_vfs_scalar_syscalls.py',
    'tests/test_x86_vfs_syscall_frame.py',
    'tests/test_x86_vfs_truncate_syscalls.py',
    'tests/test_x86_vfs_write_commit.py',
    'tests/test_x86_vfs_write_preflight.py',
    'tests/test_x86_vfs_write_user.py',
    'tests/usercopy_vfs_support.py',
    'tests/vfs_close_range_support.py',
    'tests/vfs_dense_seek_syscall_support.py',
    'tests/vfs_dupfd_model.py',
    'tests/vfs_dupfd_query_support.py',
    'tests/vfs_dupfd_syscall_support.py',
    'tests/vfs_exec_io_syscall_support.py',
    'tests/vfs_exec_pio_syscall_support.py',
    'tests/vfs_fcntl_syscall_support.py',
    'tests/vfs_fionread_support.py',
    'tests/vfs_fstat_support.py',
    'tests/vfs_getcwd_support.py',
    'tests/vfs_io_syscall_support.py',
    'tests/vfs_lifecycle_syscall_support.py',
    'tests/vfs_linked_io_support.py',
    'tests/vfs_newfstatat_support.py',
    'tests/vfs_open_syscall_support.py',
    'tests/vfs_path_stat_support.py',
    'tests/vfs_pio_preflight_support.py',
    'tests/vfs_read_preflight_support.py',
    'tests/vfs_read_stage_support.py',
    'tests/vfs_replace_syscall_support.py',
    'tests/vfs_scalar_syscall_support.py',
    'tests/vfs_status_flags_support.py',
    'tests/vfs_truncate_syscall_support.py',
    'tests/vfs_unified_dispatch_support.py',
    'tests/vfs_write_commit_support.py',
    'tests/vfs_write_preflight_support.py',
    'tests/virtio_blk_legacy_support.py',
    'tools/author_disk_init_bitmap_pmm_callers_v2.py',
    'tools/author_disk_init_exec_fetch.py',
    'tools/author_disk_init_owned_iovec.py',
    'tools/author_disk_init_owned_piov2.py',
    'tools/author_disk_init_pio.py',
    'tools/author_disk_init_usercopy_frame.py',
    'tools/author_disk_init_usercopy_plan.py',
    'tools/author_disk_init_usercopy_transfer.py',
    'tools/author_disk_init_vm_frame.py',
    'tools/author_hia_scalar_prelink.py',
    'tools/author_hia_view_prelink.py',
    'tools/author_hia_view_prelink24.py',
    'tools/author_hia_view_prelink32.py',
    'tools/author_pmm_multi_arena_linux_bitmap_adapter_v1.py',
    'tools/author_vfs_frame_getcwd.py',
    'tools/author_vfs_frame_newfstatat.py',
    'tools/author_vfs_frame_path_stat.py',
    'tools/author_x86_vfs_getcwd.py',
    'tools/author_x86_vfs_newfstatat.py',
    'tools/author_x86_vfs_path_stat.py',
    'tools/bootstrap_hia_irq_user.py',
    'tools/bootstrap_hia_kernel.py',
    'tools/bootstrap_hia_link_disjoint.py',
    'tools/bootstrap_hia_link_scalar.py',
    'tools/bootstrap_hia_link_subviews.py',
    'tools/bootstrap_hia_link_views.py',
    'tools/bootstrap_hia_syscall_capture.py',
    'tools/bootstrap_hia_user_frame.py',
    'tools/bootstrap_hia_user_views.py',
    'tools/bootstrap_hia_vm_views.py',
    'tools/build_hia_linux_vfs_dispatch.py',
    'tools/build_hia_vfs_iovec.py',
    'tools/build_hia_vfs_linked_io.py',
    'tools/build_hia_vfs_preadv.py',
    'tools/build_hia_vfs_preadv2.py',
    'tools/build_hia_vfs_read_stage.py',
    'tools/build_hia_vfs_write_user.py',
    'tools/build_hia_virtio_snapshot.py',
    'tools/build_linux_shmem_reference.py',
    'tools/check_stack_unsigned_core_arithmetic.py',
    'tools/disk_init_resource_layout.py',
    'tools/hia_link_disjoint_overlay.py',
    'tools/hia_link_scalar_overlay.py',
    'tools/hia_link_subviews_overlay.py',
    'tools/hia_link_views_overlay.py',
    'tools/hia_object_snapshot.py',
    'tools/hia_ordinary_elf.py',
    'tools/hia_user_views_overlay.py',
    'tools/hia_view_prelink24.py',
    'tools/hia_view_prelink32.py',
    'tools/hia_vm_views_overlay.py',
    'tools/userviews_contract.py',
    'tools/vm_views_contract.py',
)


def source_paths():
    return {name: ROOT / name for name in REQUIRED_SOURCE_FILES}


def inspect_object(path, name):
    raw = Path(path).read_bytes(); parsed = elf(raw); records = abi_records(Path(path))
    assert struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
    assert {row['name'] for row in records if row['kind'] == 2} == set(public_names(name))
    assert sorted(row['name'] for row in records if row['kind'] == 1) == sorted(IMPORTS[name])
    assert len(records) == len(public_names(name)) + len(IMPORTS[name])
    for row in records:
        helper = row['name'] in ('pmm_count_call', 'um_call')
        assert row['contract'] == 1 and row['register_words'] == (2 if helper else 6) and row['effects'] == 14
        assert row['parameters'] == ([7] if helper else [6, 7, 7])
        assert row['result'] == (1 if row['name'] in U64_EXPORTS else 3)
        assert row['calls'] == (1 if row['kind'] == 1 else 0)
    return dict(object=identity(path), text_bytes=parsed['sections']['.text']['size'],
                text_sha256=sha(parsed['sections']['.text']['data']), abi=records)


def compile_object(output, name, compiler):
    raw = source_bytes(name); (output / (name + '.hepta')).write_bytes(raw); objects = []
    for index in range(2):
        stem = output / f'{name}.compile-{index}'
        command = dict(argv=[str(compiler)], environment={'PATH': ''}, timeout=60,
                       compiler=identity(compiler), source=identity(output / (name + '.hepta')))
        save(str(stem) + '.command.json', command)
        result = subprocess.run(command['argv'], input=raw, env=command['environment'],
                                capture_output=True, timeout=60, check=False)
        Path(str(stem) + '.stdout').write_bytes(result.stdout); Path(str(stem) + '.stderr').write_bytes(result.stderr)
        save(str(stem) + '.status.json', dict(command, returncode=result.returncode,
             stdout=identity(str(stem) + '.stdout'), stderr=identity(str(stem) + '.stderr')))
        assert result.returncode == 0 and result.stdout[:4] == b'\x7fELF' and not result.stderr
        objects.append(result.stdout)
    assert objects[0] == objects[1]
    path = output / (name + '.o'); path.write_bytes(objects[0])
    return dict(source=identity(output / (name + '.hepta')), compiler=identity(compiler), **inspect_object(path, name))


def linked_text(paths, library):
    final_raw = Path(library).read_bytes(); final = elf(final_raw)
    publics = sorted(public for name in paths for public in public_names(name))
    hia_ordinary_elf.validate(final_raw, final, publics)
    text = final['sections']['.text']; bindings = []; spans = []
    for name, path in paths.items():
        raw = Path(path).read_bytes(); parsed = elf(raw)
        entry = parsed['symbols'][PUBLIC[name]]
        base = final['symbols'][PUBLIC[name]]['value'] - entry['value']
        expected = bytearray(parsed['sections']['.text']['data']); relocations = []
        for offset, info, addend in struct.iter_unpack('<QQq', parsed['sections']['.rela.text']['data']):
            symbol = parsed['records'][info >> 32]['name']
            assert info & 0xffffffff == 4 and addend == -4 and expected[offset - 1] == 0xe8
            assert expected[offset:offset + 4] == bytes(4) and symbol in publics
            delta = final['symbols'][symbol]['value'] + addend - (base + offset)
            assert -(1 << 31) <= delta < 1 << 31
            struct.pack_into('<i', expected, offset, delta)
            relocations.append(dict(offset=offset, symbol=symbol, displacement=delta))
        at = base - text['address']; assert at >= 0
        assert text['data'][at:at + len(expected)] == expected
        spans.append((at, at + len(expected)))
        bindings.append(dict(name=name, object=identity(path), offset=at, bytes=len(expected),
                             linked_text_sha256=sha(expected), relocations=relocations))
    spans.sort(); assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    return bindings, native.reconstruct_stack(final, publics, shutil.which('objdump'))


def link_graph(output, paths, core, linker):
    output.mkdir(); hashes = [sha(path.read_bytes()) for path in paths.values()]
    with sealed_objects(list(paths.values()), hashes) as sealed:
        lib, gate, receipt = native.prelink.load_gate(output, core)
        packed = bundle(sealed['payloads']); (output / 'bundle.bin').write_bytes(packed)
        code, answer, workspace = gate_call(gate, packed)
        (output / 'gate-output.bin').write_bytes(answer); (output / 'gate-workspace.bin').write_bytes(workspace)
        assert code == 0 and answer[:8] == b'HIALVO01'
        library = output / 'subject.so'
        command = [str(linker), '-shared', '--no-undefined', '-Bsymbolic', '--hash-style=gnu',
                   '--build-id=none', '-z', 'noexecstack', '-o', str(library), *map(str, sealed['paths'])]
        result = subprocess.run(command, capture_output=True, timeout=60,
                                pass_fds=sealed['descriptors'], check=False)
        (output / 'link.stdout').write_bytes(result.stdout); (output / 'link.stderr').write_bytes(result.stderr)
        save(output / 'link.json', dict(argv=command, returncode=result.returncode, tool=identity(linker)))
        assert result.returncode == 0 and not result.stdout and not result.stderr
        verify_originals(list(paths.values()), sealed['payloads'])
        bindings, stack = linked_text(paths, library)
        return dict(objects={name: identity(path) for name, path in paths.items()}, library=identity(library),
                    prelink=dict(code=code, receipt=receipt, seals=sealed['seals']), bindings=bindings, stack=stack)


def required_artifacts(sources):
    result = {'inputs/' + name for name in sources}
    for name in OBJECT_NAMES:
        result.update('objects/' + name + suffix for suffix in ('.hepta', '.o'))
        result.update(f'objects/{name}.compile-{index}.{suffix}' for index in range(2)
                      for suffix in ('command.json', 'status.json', 'stdout', 'stderr'))
    for name in GRAPHS:
        result.update(name + '/' + member for member in GRAPH_FILES)
    return result


def build(output, tools):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    compilers = {name: Path(path).resolve() for name, path in tools.items()}
    assert set(compilers) == {'core', 'views', 'disjoint'}
    report = dict(schema=SCHEMA, status='COMPILED', output=str(output), binding=caller_binding(),
                  compilers={name: identity(path) for name, path in compilers.items()},
                  qualifications=dict(views=original.views.validate_compiler(compilers['views'].parent),
                                      disjoint=original.disjoint.validate_compiler(compilers['disjoint'].parent)),
                  tools={name: identity(shutil.which(name)) for name in ('ld', 'objdump')},
                  source_inputs={name: identity(path) for name, path in source_paths().items()},
                  objects={}, graphs={}, artifacts={}, subject_compiler_invocations=2 * len(OBJECT_NAMES),
                  gate_compiler_invocations=len(GRAPHS), subject_calls=0, guest_executions=0,
                  default_runtime_installed=False, full_linux_acceptance='HOLD')
    save(output / 'failed-build-attempt.json', dict(status='RUNNING', output=str(output)))
    for name, row in report['source_inputs'].items():
        target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(Path(row['path']).read_bytes())
    objects = output / 'objects'; objects.mkdir()
    for name in OBJECT_NAMES:
        report['objects'][name] = compile_object(objects, name, compilers[
            'views' if name in ('discover', 'old-pages') else 'disjoint'])
    for name, selected in GRAPHS.items():
        paths = {key: Path(report['objects'][key]['object']['path']) for key in selected}
        report['graphs'][name] = link_graph(output / name, paths, compilers['core'], Path(report['tools']['ld']['path']))
    (output / 'failed-build-attempt.json').unlink()
    report['artifacts'] = {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob('*')) if path.is_file()}
    save(output / 'report.json', report); verify_build(report)
    return report


def verify_gate(output, paths, record):
    lock = native.prelink.load_lock()
    receipt = dict(source_sha256=lock['source_sha256'], object_sha256=lock['object_sha256'],
                   loaded_complete_text_sha256=lock['text_sha256'], loaded_complete_text_unchanged=True,
                   compiler_sha256=lock['compiler_sha256'], undefined_symbols=[], profile=lock['profile'],
                   lock_sha256=sha(native.prelink.LOCK_PATH.read_bytes()), object_capacity=24,
                   abi_record_capacity=1024, output_bytes=256, workspace_bytes=65536,
                   original_16_object_gate_and_locks_unchanged=True)
    assert canonical(record['prelink']) == canonical(dict(code=0, receipt=receipt, seals=15))
    assert (output / 'gate.hepta').read_bytes() == native.prelink.SOURCE.read_bytes()
    obj = (output / 'gate.o').read_bytes()
    assert sha(obj) == lock['object_sha256'] and (output / 'gate.stdout').read_bytes() == obj
    assert (output / 'gate.stderr').read_bytes() == b''
    gate_text = elf(obj)['sections']['.text']['data']; gate_linked = elf((output / 'gate.so').read_bytes())
    assert gate_linked['sections']['.text']['data'] == gate_text and sha(gate_text) == lock['text_sha256']
    assert not any(row['name'] and row['section'] == 0 for row in gate_linked['records'])
    raws = [path.read_bytes() for path in paths.values()]
    assert (output / 'bundle.bin').read_bytes() == bundle(raws)
    answer = (output / 'gate-output.bin').read_bytes()
    records = sum(len(abi_records(path)) for path in paths.values())
    relocations = sum(elf(raw)['sections']['.rela.text']['size'] // 24 for raw in raws)
    assert len(answer) == 256 and answer[:8] == b'HIALVO01'
    assert struct.unpack_from('<3Q', answer, 8) == (len(paths), records, relocations)
    assert sorted(struct.unpack_from('<' + 'Q' * len(paths), answer, 32)) == list(range(len(paths)))
    assert answer[32 + 8 * len(paths):] == bytes(256 - 32 - 8 * len(paths))
    assert len((output / 'gate-workspace.bin').read_bytes()) == 65536


def verify_build(report):
    expected_fields = {'schema', 'status', 'output', 'binding', 'compilers', 'qualifications', 'tools',
                       'source_inputs', 'objects', 'graphs', 'artifacts', 'subject_compiler_invocations',
                       'gate_compiler_invocations', 'subject_calls', 'guest_executions',
                       'default_runtime_installed', 'full_linux_acceptance'}
    assert set(report) == expected_fields and report['schema'] == SCHEMA and report['status'] == 'COMPILED'
    output = Path(report['output']); assert output.is_absolute() and output.resolve() == output
    assert canonical(read_json((output / 'report.json').read_bytes())) == canonical(report)
    assert report['binding'] == caller_binding()
    assert report['default_runtime_installed'] is False and report['full_linux_acceptance'] == 'HOLD'
    for key, value in (('subject_compiler_invocations', 2 * len(OBJECT_NAMES)), ('gate_compiler_invocations', len(GRAPHS)),
                       ('subject_calls', 0), ('guest_executions', 0)):
        assert type(report[key]) is int and report[key] == value
    sources = source_paths(); assert set(report['source_inputs']) == set(sources)
    for name, path in sources.items():
        bound_identity(path, report['source_inputs'][name])
        assert (output / 'inputs' / name).read_bytes() == path.read_bytes()
    expected = required_artifacts(sources)
    actual = {str(path.relative_to(output)) for path in output.rglob('*') if path.is_file() and path != output / 'report.json'}
    assert set(report['artifacts']) == actual == expected
    for name in expected:
        bound_identity(output / name, report['artifacts'][name])
    assert set(report['compilers']) == {'core', 'views', 'disjoint'} and set(report['tools']) == {'ld', 'objdump'}
    for row in (*report['compilers'].values(), *report['tools'].values()):
        bound_identity(row['path'], row)
    core_lock = read_json((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
    assert report['compilers']['core']['sha256'] == core_lock['compiler_sha256']
    assert report['qualifications'] == dict(
        views=original.views.validate_compiler(Path(report['compilers']['views']['path']).parent),
        disjoint=original.disjoint.validate_compiler(Path(report['compilers']['disjoint']['path']).parent))
    assert set(report['objects']) == set(OBJECT_NAMES) and set(report['graphs']) == set(GRAPHS)
    for name in OBJECT_NAMES:
        directory = output / 'objects'; source = directory / (name + '.hepta'); obj = directory / (name + '.o')
        compiler = report['compilers']['views' if name in ('discover', 'old-pages') else 'disjoint']
        assert source.read_bytes() == source_bytes(name)
        expected_row = dict(source=identity(source), compiler=compiler, **inspect_object(obj, name))
        assert canonical(report['objects'][name]) == canonical(expected_row)
        for index in range(2):
            stem = directory / f'{name}.compile-{index}'
            command = dict(argv=[compiler['path']], environment={'PATH': ''}, timeout=60,
                           compiler=compiler, source=identity(source))
            assert read_json(Path(str(stem) + '.command.json').read_bytes()) == command
            status = dict(command, returncode=0, stdout=identity(str(stem) + '.stdout'),
                          stderr=identity(str(stem) + '.stderr'))
            assert canonical(read_json(Path(str(stem) + '.status.json').read_bytes())) == canonical(status)
            assert Path(str(stem) + '.stdout').read_bytes() == obj.read_bytes()
            assert Path(str(stem) + '.stderr').read_bytes() == b''
    for name, names in GRAPHS.items():
        directory = output / name; row = report['graphs'][name]
        assert set(row) == {'objects', 'library', 'prelink', 'bindings', 'stack'}
        paths = {key: output / 'objects' / (key + '.o') for key in names}
        assert row['objects'] == {key: identity(path) for key, path in paths.items()}
        assert row['library'] == identity(directory / 'subject.so')
        verify_gate(directory, paths, row)
        command = read_json((directory / 'link.json').read_bytes())
        assert set(command) == {'argv', 'returncode', 'tool'}
        assert type(command['returncode']) is int and command['returncode'] == 0
        assert command['tool'] == report['tools']['ld']
        assert command['argv'][:10] == [report['tools']['ld']['path'], '-shared', '--no-undefined',
            '-Bsymbolic', '--hash-style=gnu', '--build-id=none', '-z', 'noexecstack', '-o', str(directory / 'subject.so')]
        tails = command['argv'][10:]
        assert len(tails) == len(paths) and len(set(tails)) == len(tails)
        assert all(type(path) is str and path.startswith('/proc/self/fd/') and path[14:].isdigit() for path in tails)
        assert (directory / 'link.stdout').read_bytes() == (directory / 'link.stderr').read_bytes() == b''
        bindings, stack = linked_text(paths, directory / 'subject.so')
        assert canonical(row['bindings']) == canonical(bindings) and canonical(row['stack']) == canonical(stack)
    return report
