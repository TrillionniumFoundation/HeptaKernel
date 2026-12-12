# SPDX-License-Identifier: GPL-2.0-only
"""Bind the native temporary loader-alias retirement owner.

This helper only compiles, renames ELF symbols, seals and compares bytes.
It never calls the privileged retirement function on the host. The final
runtime linker must seal the complete collection again for the duration of
linking. Retirement qualification belongs to actual guest CPU observations.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native alias retirement binding requires Python assertions')

import ext2_vfs_syscall_build_support as standalone

ROOT = standalone.ROOT
ABI = ROOT / 'compatibility/disk-init-loader-alias-retire-abi.json'
REQUEST_ABI = ROOT / 'compatibility/disk-init-user-paging-abi.json'
ENTRIES = {
    'loader_alias_retire': ('src/disk_init_loader_alias_retire.hepta',
                           'native_disk_init_loader_alias_retire',
                           'request:u64,tables:u64,receipt:u64'),
}
EXPORTS = {name: row[1] for name, row in ENTRIES.items()}
PROFILE = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
RETAINED = (
    ('src/disk_init_user_paging.hepta', 'paging_claim_valid', 'retire_claim_valid',
     'scalar-read-adaptation'),
    ('src/disk_init_user_paging.hepta', 'paging_extent', 'retire_extent', 'rename'),
    ('src/disk_init_user_paging.hepta', 'paging_disjoint', 'retire_disjoint', 'rename'),
    ('src/disk_init_user_paging.hepta', 'paging_expected', 'retire_bootstrap', 'rename'),
    ('src/x86_guest_anon_publish.hepta', 'paging_mode', 'retire_mode', 'rename'),
    ('src/disk_init_timer_start.hepta', 'load64', 'retire_load64', 'rename'),
    ('src/disk_init_timer_start.hepta', 'store64', 'retire_store64', 'rename'),
)
sha, identity = standalone.sha, standalone.identity


def source_paths():
    return {Path(__file__).resolve(), ABI, REQUEST_ABI,
            *(ROOT / row[0] for row in ENTRIES.values()),
            *(ROOT / row[0] for row in RETAINED),
            Path(standalone.__file__).resolve(), Path(standalone.disk.__file__).resolve(),
            Path(standalone.kernel.__file__).resolve(), standalone.kernel.LOCK,
            ROOT / 'tools/hia_object_snapshot.py'}


def _function(source, name):
    functions = re.findall(rb'^fn ' + re.escape(name.encode()) + rb'\(.*?^end\n',
                           source, re.MULTILINE | re.DOTALL)
    assert len(functions) == 1, ('one exact HIA function', name, len(functions))
    return functions[0]


def source_binding():
    abi = json.loads(ABI.read_bytes())
    assert abi['schema'] == 'heptakernel.disk-init-loader-alias-retire-abi.v1'
    assert abi['profile'] == 'hepta.hia.program.kernel-tlb.v1'
    assert set(abi['entries']) == set(ENTRIES)
    assert abi['root_bytes'] == [320, 24576, 64]
    assert abi['root_alignments'] == [8, 4096, 8]
    assert abi['literal_kernel_range'] == [0x100000, 0x3ff000]
    assert abi['request_abi'] == str(REQUEST_ABI.relative_to(ROOT))
    assert abi['request_version'] == 3
    assert (abi['request_claim_offset'], abi['request_claim_bytes']) == (64, 256)
    request_contract = json.loads(REQUEST_ABI.read_bytes())
    assert request_contract['schema'] == 'heptakernel.disk-init-user-paging-abi.v3'
    assert abi['table_page_order'] == ['pml4', 'pdpt', 'kernel_pd', 'copy_pt', 'user_pd', 'user_pt']
    assert abi['table_entries'] == 3072
    assert abi['required_parent_indices'] == [0, 256, 512, 513, 1027, 2048]
    assert abi['copy_pt_indices'] == [16, 17, 18, 19, 20]
    assert abi['table_byte_offsets'] == [12416, 12424, 12432, 12440, 12448]
    assert abi['status'] == dict(success=0, invalid_geometry_request_or_mode=6,
                                 stale_cr3_or_required_parent=9, unexpected_table=10,
                                 interrupts_enabled=16, nonzero_receipt=17)
    assert abi['status_encoding'] == 'u64'
    assert abi['refusal_precedence'] == ['IF', 'paging-mode', 'numeric-root-geometry',
        'request-claim-image-extents', 'empty-receipt', 'active-CR3', 'required-parents',
        'complete-post-paging-tables']
    assert abi['receipt'] == dict(bytes=64, encoding='8 little-endian u64 words',
        fields=['magic', 'version', 'table_base', 'loader_alias', 'retired_pages',
                'cr3_before', 'cr3_after', 'reserved'],
        initially_zero=True, magic=int.from_bytes(b'HKLDR001', 'little'),
        magic_ascii='HKLDR001', magic_published_last=True, reserved_zero=True, version=1)
    assert abi['admission'] == dict(
        numeric_ranges_checked_before_first_memory_load=True,
        pairwise_disjoint_roots=True, copy_window_disjoint_from_all_roots=True,
        all_roots_inside_declared_kernel_image=True,
        request_table_base_equals_actual_argument=True, complete_claim_revalidated=True,
        all_3072_table_entries_checked=True, absent_entries_exact_zero=True,
        parent_hardware_ignored_bits=32, leaf_hardware_ignored_bits=96,
        huge_leaf_indices=[1024, 1536], huge_range_parent_exception=1027,
        copy_leaf_indices=[1536, 2048], user_leaf_indices=[2560, 3072],
        cr0_required=0x80010001, cr4_mask=0x21020, cr4_required=0x20,
        efer_required=0xd00, actual_cr3_equals_tables=True,
        privileged_reads_use_read32_pairs=True,
        all_ordinary_refusals_before_explicit_memory_stores=True)
    assert abi['publication'] == dict(clear_value=0, retired_leaf_entries=5,
        loader_alias=0x610000, loader_alias_bytes=20480, high_mirror=0xffff800000610000,
        shared_low_and_high_leaf_table=True, sequential_stores_under_exclusive_bsp=True,
        atomic_multiword_publication=False, same_root_cr3_reload=True,
        post_store_refusal=False, tlb_reload_before_receipt=True,
        cr3_before_and_after_equal_tables=True, only_retirement_leaves_and_receipt_written=True,
        all_user_mappings_preserved=True, all_six_frames_retained=True,
        pmm_metadata_unchanged=True, physical_frame_contents_untouched=True,
        smp_shootdown=False)
    assert abi['scope'] == dict(standalone_contract_qualifies_default_runtime=False,
        dynamic_vm_syscalls=False, physical_frame_reclamation=False, scheduler=False, smp=False)
    assert not abi['privileged_success_executed_on_host']
    assert not abi['mixed_profile_prelink_claimed'] and abi['full_linux_acceptance'] == 'HOLD'
    sources = {}
    for name, (relative, export, argument) in ENTRIES.items():
        path = ROOT / relative
        source = path.read_bytes()
        assert source.startswith(PROFILE)
        assert abi['entries'][name] == dict(source=relative, source_sha256=sha(source),
            native_export='f0', linked_export=export, argument=argument, result='u64',
            public_symbol_rename_only=True)
        assert b'fn f0(' + argument.encode() + b') -> (u64)' in source
        sources[name] = identity(path)
    owner = (ROOT / ENTRIES['loader_alias_retire'][0]).read_bytes()
    retained_helpers = []
    for relative, old, new, adaptation in RETAINED:
        original_source = (ROOT / relative).read_bytes()
        original = _function(original_source, old)
        adapted = original.replace(old.encode(), new.encode())
        if adaptation == 'scalar-read-adaptation':
            adapted = (adapted.replace(b'paging_extent', b'retire_extent')
                       .replace(b'paging_read', b'retire_load64')
                       .replace(b'readbuf', b'u64').replace(b'usize', b'u64')
                       .replace(b'effects(read,trap)', b'effects(privilege,read,trap)'))
        else:
            assert adapted.replace(new.encode(), old.encode()) == original
        assert _function(owner, new) == adapted
        retained_helpers.append(dict(source=relative, source_sha256=sha(original_source),
            original_function=old, function=new, adaptation=adaptation,
            original_function_sha256=sha(original), adapted_function_sha256=sha(adapted)))
    assert abi['retained_helpers'] == retained_helpers
    return dict(abi=identity(ABI), request_abi=identity(REQUEST_ABI), contract=abi,
                sources=sources, retained_helpers=retained_helpers,
                source_bodies_unchanged=True, adaptation='public ELF symbol name only')


def build(output, args, original):
    """Return one separately bound privileged owner using the existing lock.

    ``original`` is the existing disk-exec build report providing validated
    ``compiler_identities``, ``tools`` and ``toolchains`` dictionaries.
    Add the returned object lists and standalone rows to the complete native
    runtime before its ordinary sealed final-link operation.
    """
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-loader-alias-retire-build.v1', status='COMPILING',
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
    assert built['schema'] == 'heptakernel.disk-init-loader-alias-retire-build.v1'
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

