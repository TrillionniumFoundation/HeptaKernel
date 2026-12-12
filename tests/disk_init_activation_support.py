# SPDX-License-Identifier: GPL-2.0-only
"""Bind native descriptor, CR3, PIC and stop owners for the default runtime.

This helper only compiles, renames ELF symbols, seals and compares bytes.
It never calls the privileged terminal functions on the host. The final
runtime linker must seal the complete collection again for the duration of
linking. Activation qualification belongs to actual guest CPU observations.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native activation binding requires Python assertions')

import ext2_vfs_syscall_build_support as standalone

ROOT = standalone.ROOT
ABI = ROOT / 'compatibility/disk-init-activation-abi.json'
ENTRIES = {
    'idt_activate': ('src/x86_idt_activate.hepta', 'native_disk_init_idt_activate', 'descriptor:u64'),
    'tss_activate': ('src/x86_tss_activate.hepta', 'native_disk_init_tss_activate', 'selector:u16'),
    'paging_reload': ('src/x86_cr3_switch.hepta', 'native_disk_init_cr3_reload',
                      'expected:u64,candidate:u64,phys_bits:u64'),
    'pic_mask': ('src/x86_pic_mask_all.hepta', 'native_disk_init_pic_mask_all', ''),
    'stop_report': ('src/disk_init_stop_report.hepta', 'native_disk_init_stop_report',
                    'phase:u64,status:u64'),
}
EXPORTS = {name: row[1] for name, row in ENTRIES.items()}
PROFILE = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
sha, identity = standalone.sha, standalone.identity


def source_paths():
    return {Path(__file__).resolve(), ABI, *(ROOT / row[0] for row in ENTRIES.values()),
            Path(standalone.__file__).resolve(), Path(standalone.disk.__file__).resolve(),
            Path(standalone.kernel.__file__).resolve(), standalone.kernel.LOCK,
            ROOT / 'tools/hia_object_snapshot.py'}


def source_binding():
    abi = json.loads(ABI.read_bytes())
    assert abi['schema'] == 'heptakernel.disk-init-activation-abi.v1'
    assert abi['profile'] == 'hepta.hia.program.kernel-tlb.v1'
    assert set(abi['entries']) == set(ENTRIES)
    assert abi['idt']['descriptor_alignment'] == 16 and abi['idt']['descriptor_bytes'] == 10
    assert abi['idt']['required_limit'] == 4095
    assert abi['idt']['status'] == dict(success=0, invalid_address=6, interrupts_enabled=16)
    assert (abi['tss']['selector'], abi['tss']['initial_tr']) == (32, 0)
    assert (abi['tss']['descriptor_type_before'], abi['tss']['descriptor_type_after_in_gdt']) == (0x89, 0x8b)
    assert abi['tss']['status'] == dict(success=0, invalid_selector=6, already_active=9,
                                      interrupts_enabled=16)
    assert abi['cr3']['status'] == dict(success=0, invalid_argument=6, stale_root=9,
                                      interrupts_enabled=16)
    assert abi['cr3']['physical_bits'] == 32 and abi['cr3']['same_root_reload']
    assert abi['cr3']['expected_and_candidate'] == 'actual linked pml4'
    assert abi['cr3']['root_alignment'] == 4096
    assert abi['cr3']['root_exclusive_maximum'] == 0x400000
    assert not abi['cr3']['pcid_or_noflush_flags'] and not abi['cr3']['smp_shootdown']
    assert abi['pic']['status'] == dict(success=0, readback_mismatch=9, interrupts_enabled=16)
    assert abi['pic']['ports'] == [0x21, 0xa1] and abi['pic']['mask'] == 255
    assert abi['pic']['readback_required'] and not abi['pic']['remap_or_eoi']
    assert abi['stop_report']['status'] == dict(success=0, interrupts_enabled=16)
    assert abi['stop_report']['port'] == 0xe9 and abi['stop_report']['output_bytes'] == 66
    assert abi['stop_report']['caller_halts_on_every_result']
    assert abi['stop_report']['caller_restores_original_stack']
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
    return dict(abi=identity(ABI), contract=abi, sources=sources,
                source_bodies_unchanged=True, adaptation='public ELF symbol name only')


def build(output, args, original):
    """Return separately bound terminal rows using the existing lock.

    ``original`` is the existing disk-exec build report providing validated
    ``compiler_identities``, ``tools`` and ``toolchains`` dictionaries.
    Add the returned object lists and standalone rows to the complete native
    runtime before its ordinary sealed final-link operation.
    """
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-activation-build.v1', status='COMPILING',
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
    assert built['schema'] == 'heptakernel.disk-init-activation-build.v1'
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


def cpu_descriptor_state(text):
    """Parse the actual HMP CPU snapshot without inferring state from memory."""
    # QMP returns CRLF in the HMP string. Path.read_text() normalizes those
    # line endings, so a parser checked only on retained files can miss the
    # actual wire representation. Match one logical line at a time and keep
    # whitespace within a descriptor record strictly horizontal.
    lines = text.splitlines()
    values = {}
    for name, prefix in (('IDT', 'idtr'), ('GDT', 'gdtr')):
        pattern = re.compile(name + r'[ \t]*=[ \t]*([0-9a-f]+)[ \t]+([0-9a-f]+)[ \t]*', re.I)
        matches = [match.groups() for line in lines if (match := pattern.fullmatch(line))]
        assert len(matches) == 1, ('missing or ambiguous CPU descriptor table', name)
        values[prefix + '_base'], values[prefix + '_limit'] = (int(value, 16) for value in matches[0])
    pattern = re.compile(r'TR[ \t]*=[ \t]*([0-9a-f]+)[ \t]+([0-9a-f]+)[ \t]+'
                         r'([0-9a-f]+)[ \t]+([0-9a-f]+)(?:[ \t]+[^\r\n]*)?', re.I)
    matches = [match.groups() for line in lines if (match := pattern.fullmatch(line))]
    assert len(matches) == 1, 'missing or ambiguous CPU task register'
    for name, value in zip(('tr_selector', 'tr_base', 'tr_limit', 'tr_flags'), matches[0], strict=True):
        values[name] = int(value, 16)
    return values


def observe_cpu_tables(registers, symbols):
    """Require the actual activated roots; do not conflate TR cache and GDT."""
    expected = dict(idtr_base=symbols['idt'], idtr_limit=4095,
                    gdtr_base=symbols['gdt'], gdtr_limit=71,
                    tr_selector=32, tr_base=symbols['tss'], tr_limit=103)
    for name, value in expected.items():
        assert registers[name] == value, ('CPU descriptor state', name, registers[name], value)
    # QEMU retains the available type in its hidden TR descriptor cache,
    # while LTR sets busy in GDT memory. The memory observer checks 0x8b.
    assert registers['tr_flags'] == 0x8900, ('pinned QEMU TR cache flags', registers['tr_flags'])
    return dict(status='PASS', actual_cpu_state={name: registers[name] for name in (*expected, 'tr_flags')},
                idtr_and_tr_observed=True, cached_tr_flags_separate_from_gdt_busy=True,
                interrupt_delivery_qualified=False)
