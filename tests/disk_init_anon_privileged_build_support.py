# SPDX-License-Identifier: GPL-2.0-only
"""Bind exclusive-BSP anonymous-VM page zero and parent publication owners.

The two objects use the existing locked native kernel compiler. This helper
compiles and seals them without executing privileged instructions on the host.
Their future borrowed-view caller must authenticate its actual resident roots,
the original initial-user baseline and the live anonymous ledger separately.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native anonymous VM binding requires Python assertions')

import ext2_vfs_syscall_build_support as standalone
import disk_init_resource_layout as resource_layout

ROOT = standalone.ROOT
ABI = ROOT / 'compatibility/disk-init-arena-anon-privileged-abi.json'
ENTRIES = {
    'publish': ('src/disk_init_arena_anon_publish.hepta', 'native_disk_init_anon_publish',
        'request:u64,request_bytes:u64,current:u64,current_bytes:u64,candidate:u64,candidate_bytes:u64'),
    'zero': ('src/disk_init_arena_anon_zero.hepta', 'native_disk_init_anon_zero',
        'request:u64,request_bytes:u64,before:u64,before_bytes:u64,after:u64,after_bytes:u64'),
}
EXPORTS = {name: row[1] for name, row in ENTRIES.items()}
PROFILE = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
RETAINED = (
    ('src/x86_guest_anon_publish.hepta', 'paging_mode', 'av_mode'),
    ('src/disk_init_timer_start.hepta', 'load64', 'av_load64'),
    ('src/disk_init_timer_start.hepta', 'store64', 'av_store64'),
    ('src/disk_init_user_paging.hepta', 'paging_extent', 'av_extent'),
    ('src/disk_init_user_paging.hepta', 'paging_disjoint', 'av_disjoint'),
)
sha, identity = standalone.sha, standalone.identity


def source_paths():
    return {Path(__file__).resolve(), ABI,
            *resource_layout.source_paths(),
            *(ROOT / row[0] for row in ENTRIES.values()),
            *(ROOT / row[0] for row in RETAINED),
            ROOT / 'src/pmm_multi_arena.hepta',
            Path(standalone.__file__).resolve(), Path(standalone.disk.__file__).resolve(),
            Path(standalone.kernel.__file__).resolve(), standalone.kernel.LOCK,
            ROOT / 'tools/hia_object_snapshot.py'}


def _function(source, name):
    rows = re.findall(rb'^fn ' + re.escape(name.encode()) + rb'\(.*?^end\n',
                      source, re.MULTILINE | re.DOTALL)
    assert len(rows) == 1, ('one exact HIA function', name, len(rows))
    return rows[0]


def adapted_table():
    original = _function((ROOT / 'src/x86_guest_anon_publish.hepta').read_bytes(), 'valid_table')
    adapted = original.replace(b'valid_table', b'ap_table')
    adapted = adapted.replace(b'effects(privilege,atomic,read,write,trap)',
                              b'effects(privilege,read,trap)')
    for variable, before, after in [('lo', 0x400000, 0xc01000), ('hi', 0xc00000, 0x4000000)]:
        old = ('ap_table__physical__' + variable + ':u64 = const() {"value":' + str(before) + '}').encode()
        new = ('ap_table__physical__' + variable + ':u64 = const() {"value":' + str(after) + '}').encode()
        assert adapted.count(old) == 1
        adapted = adapted.replace(old, new)
    for block in ('read', 'previous'):
        prefix = ('ap_table__' + block).encode()
        old = b'x86.atomic.cmpxchg64(' + prefix + b'__at,' + prefix + b'__z,' + prefix + b'__z)'
        new = b'call(' + prefix + b'__at,' + prefix + b'__z) {"function":"av_load64"}'
        assert adapted.count(old) == 1
        adapted = adapted.replace(old, new)
    assert b'x86.atomic.' not in adapted
    assert _function((ROOT / ENTRIES['publish'][0]).read_bytes(), 'ap_table') == adapted
    return dict(original_function_sha256=sha(original), adapted_function_sha256=sha(adapted),
                original_body_retained_except_names_two_constants_effects_and_read_transport=True)


def zero_reader_binding(source):
    """Bind the zero owner's capacity-safe readers, distinct from publisher loads."""
    byte = _function(source, 'av_byte')
    word = _function(source, 'av_load64')
    assert byte.count(b'x86.mmio.read32(') == 1
    assert b'av_byte__aligned_mask:u64 = const() {"value":18446744073709551612}' in byte
    assert b'av_byte__v6:u64 = bit.and(offset,av_byte__aligned_mask)' in byte
    assert b'av_byte__v7:u64 = int.add.wrap(base,av_byte__v6)' in byte
    assert b'av_byte__v10:u64 = int.sub.wrap(offset,av_byte__v6)' in byte
    assert b'av_byte__v13:u64 = int.shr.checked(av_byte__v9,av_byte__v12)' in byte
    assert b'compare.lt(offset,' not in byte and b'select(' not in byte
    assert b'jump octet(base,offset,initial,initial)' in word
    assert b'byte:u64 = call(bytes,at) {"function":"av_byte"}' in word
    assert b'eight:u64 = const() {"value":8}' in word
    assert b'shift:u64 = int.mul.wrap(index,eight)' in word
    assert b'part:u64 = int.shl.checked(byte,shift)' in word
    assert b'combined:u64 = bit.or(value,part)' in word
    assert b'more:bool = compare.lt(next,eight)' in word
    assert b'branch more octet(bytes,first,next,combined) done(combined)' in word
    assert b'x86.' not in word
    assert b'write' not in byte + word and b'store' not in byte + word
    entry = _function(source, 'f0')
    geometry = entry.split(b'block geometry(', 1)[1].split(b'block packet(', 1)[0]
    packet = entry.split(b'block packet(', 1)[1].split(b'block metadata(', 1)[0]
    assert b'f0__metadata_capacity:u64 = const() {"value":4096}' in geometry
    assert b'compare.eq(bn1,f0__metadata_capacity)' in geometry
    assert b'compare.eq(an1,f0__metadata_capacity)' in geometry
    assert b'call(r1,b1,a1,f0__metadata_capacity) {"function":"az_geometry"}' in geometry
    assert b'branch f0__v18 packet(r1,b1,a1) invalid()' in geometry
    assert b'f0__used_at:u64 = const() {"value":32}' in packet
    assert b'f0__used:u64 = call(r2,f0__used_at) {"function":"av_load64"}' in packet
    assert b'f0__used_minimum:u64 = const() {"value":105}' in packet
    assert b'f0__used_capacity:u64 = const() {"value":4096}' in packet
    assert b'compare.ge(f0__used,f0__used_minimum)' in packet
    assert b'compare.le(f0__used,f0__used_capacity)' in packet
    assert b'branch f0__packet_valid metadata(r2,b2,a2,f0__used) invalid()' in packet
    return dict(byte_function_sha256=sha(byte), word_function_sha256=sha(word),
                read32_alignment=4, root_capacity_bytes=4096,
                byte_index_aligned_down=True, word_uses_eight_byte_reads=True,
                packed_unaligned_word_offsets_supported=True,
                logical_used_from_request_offset=32, logical_used_range=[105, 4096],
                explicit_memory_writes=0)


def source_binding():
    resource_layout.privileged_abi_binding()
    abi = json.loads(ABI.read_bytes())
    assert abi['schema'] == 'heptakernel.disk-init-anon-privileged-abi.v1'
    assert abi['profile'] == 'hepta.hia.program.kernel-tlb.v1'
    assert set(abi['entries']) == set(ENTRIES)
    assert abi['literal_kernel_range'] == [0x100000, 0x5df000]
    assert abi['physical_window'] == [0xc01000, 0x4000000]
    assert abi['virtual_window'] == [0x40200000, 0x40240000]
    assert (abi['page_bytes'], abi['window_pages']) == (4096, 64)
    assert abi['status'] == dict(success=0, invalid_geometry_request_or_mode=6,
        stale_cr3_or_required_mapping=9, unexpected_table_or_metadata=10, interrupts_enabled=16)
    assert abi['status_encoding'] == 'u64'
    pub, zero = abi['publish'], abi['zero']
    assert pub['root_bytes'] == [128, 4096, 4096]
    assert pub['root_alignments'] == [8, 4096, 4096]
    assert pub['request_image_extent_alignment_bytes'] == 8
    assert not pub['request_extent_uses_page_aligned_helper']
    assert pub['request_fields'] == ['magic', 'version', 'operation', 'root', 'pdpt',
        'kernel_pd', 'user_pd', 'current_table', 'candidate_table', 'kernel_start',
        'kernel_end', 'virtual_window', 'window_pages', 'pool_low', 'pool_high', 'reserved']
    assert (pub['request_magic'], pub['request_magic_ascii'], pub['request_version']) == (
        int.from_bytes(b'HKVMP001', 'little'), 'HKVMP001', 1)
    assert pub['operations'] == dict(initial_attach=0, replace=1)
    assert (pub['table_entries'], pub['owned_entries'], pub['user_pd_entries_checked']) == (512, 64, 512)
    assert pub['current_and_candidate_adjacent']
    assert pub['original_table_bytes'] == 24576
    assert pub['original_page_offsets'] == dict(root=0, pdpt=4096, kernel_pd=8192,
        copy_pt=12288, user_pd=16384, user_pt=20480)
    assert (pub['parent_hardware_ignored_bits'], pub['leaf_hardware_ignored_bits']) == (32, 96)
    assert pub['required_parents'] == [dict(page='root', offset=0, target='pdpt', flags=7),
        dict(page='root', offset=2048, target='pdpt', flags=3),
        dict(page='pdpt', offset=0, target='kernel_pd', flags=7),
        dict(page='pdpt', offset=8, target='user_pd', flags=7)]
    assert (pub['preserved_initial_user_pde'], pub['owned_user_pde']) == (0, 1)
    assert pub['all_other_user_pd_entries_zero'] and pub['initial_attach_requires_both_tables_empty']
    assert pub['initial_attach_requires_absent_pde_exact_zero'] and pub['replace_requires_current_pde']
    assert (pub['initial_attach_target'], pub['replace_target']) == ('current_table', 'candidate_table')
    assert pub['only_store_root'] == 'request.user_pd + 8' and pub['write_bytes'] == 8
    assert pub['write_transport'] == 'two x86.mmio.write32 operations'
    assert pub['same_root_cr3_reload'] and not pub['ordinary_refusal_after_first_store']
    assert pub['current_and_candidate_bytes_unchanged'] and pub['request_bytes_unchanged']
    assert pub['all_six_initial_frames_retained'] and pub['old_atomic_publisher_unchanged']
    assert not pub['atomic_or_cas_publication']
    policy = pub['table_policy_adaptation']
    assert policy == dict(source='src/x86_guest_anon_publish.hepta',
        source_sha256=sha((ROOT / 'src/x86_guest_anon_publish.hepta').read_bytes()),
        original_function='valid_table', function='ap_table',
        constant_edits=[dict(variable='valid_table__physical__lo', before=0x400000, after=0xc01000),
                        dict(variable='valid_table__physical__hi', before=0xc00000, after=0x4000000)],
        transport='two scalar load64 calls replace compare-exchange reads',
        effect_change='privilege,atomic,read,write,trap -> privilege,read,trap',
        all_other_body_bytes_preserved=True)
    table_binding = adapted_table()
    request_body = _function((ROOT / ENTRIES['publish'][0]).read_bytes(), 'ap_request')
    assert request_body.count(b'\"function\":\"av_extent\"') == 3
    assert b'int.add.wrap(request,' in request_body
    assert zero['root_bytes'] == [64, 4096, 4096] and zero['root_alignments'] == [8, 8, 8]
    assert (zero['used_metadata_minimum'], zero['used_metadata_capacity']) == (105, 4096)
    assert zero['request_fields'] == ['magic', 'version', 'physical_page', 'arena_index',
        'used_metadata_bytes', 'pool_low', 'pool_high', 'reserved']
    assert (zero['request_magic'], zero['request_magic_ascii'], zero['request_version']) == (
        int.from_bytes(b'HKVMZ001', 'little'), 'HKVMZ001', 1)
    assert zero['metadata_provider_source'] == 'src/pmm_multi_arena.hepta'
    assert zero['metadata_provider_sha256'] == sha((ROOT / zero['metadata_provider_source']).read_bytes())
    for name in ('complete_before_and_after_state_validation', 'all_arena_extents_inside_pool',
                 'all_arenas_pairwise_disjoint', 'bitmap_padding_checked', 'reserved_prefix_checked',
                 'all_metadata_bytes_compared', 'all_input_roots_unchanged'):
        assert zero[name]
    assert zero['permitted_metadata_changes'] == ['one previously clear bitmap bit becomes set',
        'the same arena free count decreases by one']
    assert (zero['physical_page_alignment'], zero['write_bytes'], zero['write_count'],
            zero['write_width'], zero['write_value']) == (4096, 4096, 1024, 4, 0)
    assert not zero['ordinary_refusal_after_first_store']
    assert zero['transport'] == dict(actual_cr3_numeric_extent=24576, cr3_alignment=4096,
        pdpt_relative_offset=4096, kernel_pd_relative_offset=8192, root_low_flags=7,
        root_high_flags=3, pdpt_kernel_flags=7, huge_leaf_bytes=2097152, huge_leaf_flags=131,
        huge_leaf_hardware_ignored_bits=96, selected_physical_page_identity_checked=True,
        cr3_unchanged=True)
    assert zero['byte_read_transport'] == dict(operation='x86.mmio.read32',
        start='byte_index & ~3', word_alignment_bytes=4,
        all_reads_inside_admitted_capacity=True, logical_prefix_may_share_final_word=True)
    assert zero['word_read_transport'] == dict(operation='eight av_byte calls',
        little_endian=True, packed_unaligned_offsets_supported=True)
    assert zero['logical_metadata_bytes'] == 'request.used_metadata_bytes'
    assert zero['capacity_tail_is_backing_only']
    reader_binding = zero_reader_binding((ROOT / ENTRIES['zero'][0]).read_bytes())
    assert zero['reader_binding'] == reader_binding
    assert abi['admission'] == dict(all_argument_numeric_ranges_before_first_memory_load=True,
        pairwise_disjoint_argument_roots=True, interrupt_flag_clear_required=True,
        cr0_required=0x80010001, cr4_mask=0x21020, cr4_required=0x20, efer_required=0xd00,
        all_ordinary_refusals_before_any_explicit_memory_store=True,
        physical_pool_does_not_overlap_literal_kernel_range=True)
    assert abi['scope'] == dict(exclusive_single_bsp=True, kernel_interrupts_disabled=True,
        no_nmi_access_to_owned_state=True, requires_caller_binding_of_actual_resident_roots=True,
        requires_coordinator_authentication_of_pool_baseline_and_live_ledger=True,
        privileged_writes_outside_borrowed_views_are_explicitly_limited=True,
        pmm_or_ledger_publication=False, full_syscall_coordinator=False,
        standalone_contract_qualifies_default_runtime=False, smp_shootdown=False,
        dma_coherency_claim=False)
    assert not abi['privileged_success_executed_on_host']
    assert not abi['mixed_profile_prelink_claimed'] and abi['full_linux_acceptance'] == 'HOLD'
    sources = {}
    imports = {}
    for name, (relative, export, argument) in ENTRIES.items():
        source = (ROOT / relative).read_bytes()
        views = ['readbuf', 'mutbuf', 'readbuf'] if name == 'publish' else ['readbuf'] * 3
        assert source.startswith(PROFILE) and b'x86.atomic.' not in source
        assert abi['entries'][name] == dict(source=relative, source_sha256=sha(source),
            native_export='f0', linked_export=export, argument=argument, result='u64',
            view_parameters=views, effects=['privilege', 'read', 'write', 'trap'],
            effect_mask=30, scalar_words=6, public_symbol_rename_only=True)
        assert b'fn f0(' + argument.encode() + b') -> (u64)' in source
        sources[name] = identity(ROOT / relative)
        imports[export] = dict(parameters=views, result='u64', effects=30, scalar_words=6)
    assert abi['view_imports'] == imports
    retained = []
    for relative, old, new in RETAINED:
        original_source = (ROOT / relative).read_bytes()
        original = _function(original_source, old)
        adapted = original.replace(old.encode(), new.encode())
        assert adapted.replace(new.encode(), old.encode()) == original
        owners = ['publish'] if new == 'av_load64' else ['publish', 'zero']
        for owner in owners:
            assert _function((ROOT / ENTRIES[owner][0]).read_bytes(), new) == adapted
        retained.append(dict(source=relative, source_sha256=sha(original_source),
            original_function=old, function=new, adaptation='function name only',
            original_function_sha256=sha(original), adapted_function_sha256=sha(adapted),
            owners=owners))
    assert abi['retained_helpers'] == retained
    return dict(abi=identity(ABI), contract=abi, sources=sources, retained_helpers=retained,
                table_policy=table_binding, zero_readers=reader_binding, source_bodies_unchanged=True,
                adaptation='public ELF symbol name only')


def build(output, args, original):
    """Return two separately bound privileged owners using the existing lock.

    ``original`` is the existing disk-exec build report providing validated
    ``compiler_identities``, ``tools`` and ``toolchains`` dictionaries.
    Add the returned object lists and standalone rows to the complete native
    runtime before its ordinary sealed final-link operation.
    """
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-anon-privileged-build.v1', status='COMPILING',
                  output=str(output), runtime_qualified=False, actual_guest_executions=0,
                  privileged_success_executed_on_host=False,
                  mixed_profile_prelink_claimed=False, full_linux_acceptance='HOLD',
                  exports=EXPORTS, standalone={})
    try:
        binding = source_binding()
        compiler_dir = Path(args.kernel_compiler_dir).resolve()
        compiler = compiler_dir / 'compiler-rebuilt-2'
        qualification = standalone.kernel.validate_compiler(compiler_dir)
        assert qualification == original['toolchains']['kernel']
        assert identity(compiler) == original['compiler_identities']['kernel']
        tools = {name: Path(original['tools'][name]['path']) for name in ('ld', 'nm', 'objcopy')}
        assert {name: identity(path) for name, path in tools.items()} == {
            name: original['tools'][name] for name in tools}
        source_ids = {str(path): identity(path) for path in sorted(source_paths())}
        for path in sorted(source_paths()):
            retained = output / 'inputs' / path.relative_to(ROOT)
            retained.parent.mkdir(parents=True, exist_ok=True)
            retained.write_bytes(path.read_bytes())
            assert sha(retained.read_bytes()) == source_ids[str(path)]['sha256']
        report.update(binding=binding, source_inputs=source_ids,
                      compiler=identity(compiler), compiler_qualification=qualification,
                      tools={name: identity(path) for name, path in tools.items()})
        for name, (relative, export, _) in ENTRIES.items():
            source = (ROOT / relative).read_bytes()
            row = standalone._compile_standalone(output / name, source, compiler, export, tools)
            row.update(original_source=identity(ROOT / relative), original_source_relative=relative,
                       source_body_unchanged=True, runtime_qualified=False)
            report['standalone'][name] = row
        paths = [Path(report['standalone'][name]['path']) for name in ENTRIES]
        hashes = [report['standalone'][name]['object_sha256'] for name in ENTRIES]
        with standalone.sealed_objects(paths, hashes) as snapshot:
            assert snapshot['sha256'] == hashes
            assert [path.read_bytes() for path in snapshot['paths']] == snapshot['payloads']
            standalone.verify_originals(paths, snapshot['payloads'])
            seal = dict(object_sha256=hashes, seal_mask=snapshot['seals'],
                        immutable_memfd_readback_verified=True,
                        lifetime='this verification scope; final linker must seal its full collection')
        report.update(object_paths=list(map(str, paths)), object_sha256=hashes,
                      standalone_object_count=len(ENTRIES), sealed_snapshot=seal)
        report['artifacts'] = {str(path.relative_to(output)): identity(path)
                               for path in sorted(output.rglob('*')) if path.is_file()}
        verify(report, original)
        report.update(status='COMPILED', complete_source_and_native_text_bound=True,
                      every_original_source_reread=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        standalone.write_json(output / 'report.json', report)
    return report


def verify(built, original):
    assert built['schema'] == 'heptakernel.disk-init-anon-privileged-build.v1'
    assert built['status'] in ('COMPILING', 'COMPILED')
    assert built['binding'] == source_binding()
    assert built['exports'] == EXPORTS and set(built['standalone']) == set(ENTRIES)
    assert built['compiler'] == original['compiler_identities']['kernel']
    assert identity(built['compiler']['path']) == built['compiler']
    compiler_dir = Path(built['compiler']['path']).parent
    assert standalone.kernel.validate_compiler(compiler_dir) == built['compiler_qualification']
    assert built['compiler_qualification'] == original['toolchains']['kernel']
    for name, row in built['tools'].items():
        assert row == original['tools'][name] and identity(row['path']) == row
    output = Path(built['output'])
    assert set(built['source_inputs']) == {str(path) for path in source_paths()}
    for name, row in built['source_inputs'].items():
        assert identity(name) == row
        retained = output / 'inputs' / Path(name).relative_to(ROOT)
        assert sha(retained.read_bytes()) == row['sha256']
    for name, (relative, export, _) in ENTRIES.items():
        row = built['standalone'][name]
        assert row['original_source_relative'] == relative
        assert identity(ROOT / relative) == row['original_source']
        assert Path(row['source']['path']).read_bytes() == (ROOT / relative).read_bytes()
        for key in ('source', 'native', 'compiler'):
            assert identity(row[key]['path']) == row[key]
        assert row['compiler'] == built['compiler'] and row['export'] == export
        assert row['empty_path_identical_compiles'] == 2
        assert row['adaptation'] == 'public ELF symbol name only' and row['source_body_unchanged']
        raw = Path(row['native']['path']).read_bytes()
        named = Path(row['path']).read_bytes()
        assert sha(named) == row['object_sha256']
        assert standalone.disk.native_binding(raw, named, export) == row['native_binding']
        for ordinal in range(2):
            assert (Path(row['path']).parent / f'compile-{ordinal}.stdout').read_bytes() == raw
        assert not row['runtime_qualified']
    assert built['object_paths'] == [built['standalone'][name]['path'] for name in ENTRIES]
    assert built['object_sha256'] == [built['standalone'][name]['object_sha256'] for name in ENTRIES]
    assert built['standalone_object_count'] == len(ENTRIES)
    with standalone.sealed_objects(built['object_paths'], built['object_sha256']) as snapshot:
        assert built['sealed_snapshot']['object_sha256'] == snapshot['sha256']
        assert built['sealed_snapshot']['seal_mask'] == snapshot['seals']
        assert built['sealed_snapshot']['immutable_memfd_readback_verified']
        standalone.verify_originals(built['object_paths'], snapshot['payloads'])
    for name, row in built['artifacts'].items():
        assert Path(row['path']) == output / name and identity(row['path']) == row
    assert not built['runtime_qualified'] and built['actual_guest_executions'] == 0
    assert not built['privileged_success_executed_on_host']
    assert not built['mixed_profile_prelink_claimed'] and built['full_linux_acceptance'] == 'HOLD'
    return built



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--original-report', type=Path, required=True)
    parser.add_argument('--kernel-compiler-dir', type=Path, required=True)
    args = parser.parse_args()
    built = build(args.output, args, json.loads(args.original_report.read_bytes()))
    print(json.dumps(dict(status=built['status'], object_sha256=built['object_sha256'],
                          output=built['output']), sort_keys=True))


if __name__ == '__main__':
    main()
