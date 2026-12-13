# SPDX-License-Identifier: GPL-2.0-only
"""Bind the default runtime's native CPL3 IRQ entry and continuous PIT owners.

Privileged functions are never called on the build host. This module binds
source, compiler and complete native object bytes; actual interrupt service
is qualified by the separate default-runtime guest campaign.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native timer binding requires Python assertions')

import ext2_vfs_syscall_build_support as standalone
import bootstrap_hia_irq_user as irq_bootstrap

ROOT = standalone.ROOT
ABI = ROOT / 'compatibility/disk-init-timer-abi.json'
ENTRIES = {
    'irq_entry': ('src/x86_native_irq_user.hepta', 'native_disk_init_irq_user', 'irq', '', '()'),
    'timer_start': ('src/disk_init_timer_start.hepta', 'native_disk_init_timer_start', 'kernel',
                    'state:u64,descriptor:u64,irq_top:u64', '(u64)'),
    'timer_irq': ('src/disk_init_timer_irq.hepta', 'native_disk_init_timer_irq', 'kernel',
                  'frame:u64,state:u64', '(u64)'),
}
EXPORTS = {name: row[1] for name, row in ENTRIES.items()}
PROFILES = {'kernel': 'hepta.hia.program.kernel-tlb.v1', 'irq': 'hepta.hia.program.irq-user.v1'}
sha, identity = standalone.sha, standalone.identity


def source_paths():
    return {Path(__file__).resolve(), ABI, *(ROOT / row[0] for row in ENTRIES.values()),
            Path(standalone.__file__).resolve(), Path(standalone.disk.__file__).resolve(),
            Path(standalone.kernel.__file__).resolve(), standalone.kernel.LOCK,
            Path(irq_bootstrap.__file__).resolve(), irq_bootstrap.LOCK, irq_bootstrap.OVERLAY,
            ROOT / 'compatibility/x86-irq-user-abi.json', ROOT / 'tools/hia_object_snapshot.py',
            # The unchanged IRQ compiler validator rereads these frozen
            # predecessor overlays and original-profile qualification fixtures.
            ROOT / 'tools/hia_kernel_rf_overlay.py', ROOT / 'tools/hia_pf_user_overlay.py',
            *(ROOT / 'src' / (name+'.hepta') for name in (
                'x86_iret_user', 'x86_native_bound_irq_entry', 'x86_native_frame_slab_entry',
                'x86_native_generation_irq_entry', 'x86_native_irq_entry',
                'x86_native_kernel_frame', 'x86_native_percpu_irq', 'x86_native_slab_irq_entry'))}


def source_binding():
    abi = json.loads(ABI.read_bytes())
    assert abi['schema'] == 'heptakernel.disk-init-timer-abi.v1'
    assert abi['state_bytes'] == 256 and abi['state_alignment'] == 16
    assert abi['descriptor_bytes'] == 32 and abi['irq_stack_bytes'] == 262144
    assert abi['raw_frame'] == dict(bytes=160, state_offset=96, read_only=True)
    assert abi['divisor'] == 11932 and abi['pit_mode_command'] == 0x30
    assert abi['pic_vectors'] == [32, 40] and abi['pic_masks'] == [254, 255]
    assert abi['specific_irq0_eoi'] == 0x60
    assert abi['state_words'] == dict(version=0, ticks=8, last_isr_before=16,
        last_isr_after=24, arms=32, reserved_error=40, descriptor=48,
        expected_raw_frame=56, divisor=64, reserved_status=72,
        last_kernel_gs_base=80, reserved=88)
    assert abi['status'] == dict(success=0, invalid_geometry=6, stale_state=9,
                               hardware_mismatch=10, if_or_df_enabled=16, counter_overflow=75)
    assert abi['initial_state_all_zero'] and abi['descriptor_prefix_preserved']
    assert abi['continuous_rearm'] and not abi['test_quota_or_completion_token']
    assert abi['full_width_counters'] and not abi['counter_wrap_allowed']
    assert abi['user_gs_base'] == 0 and abi['kernel_if'] == 0
    assert abi['full_linux_acceptance'] == 'HOLD'
    assert not abi['host_privileged_execution'] and not abi['mixed_profile_prelink_claimed']
    assert set(abi['entries']) == set(ENTRIES)
    sources = {}
    for name, (relative, export, compiler, argument, result) in ENTRIES.items():
        path = ROOT / relative
        source = path.read_bytes()
        assert source.startswith(('hia-asm.v1 ' + PROFILES[compiler] + ' selfhost_elf\nexports(f0)\n').encode())
        assert b'fn f0(' + argument.encode() + b') -> ' + result.encode() in source
        assert abi['entries'][name] == dict(source=relative, source_sha256=sha(source),
            native_export='f0', linked_export=export, compiler_profile=PROFILES[compiler],
            argument=argument, result=result, public_symbol_rename_only=True)
        sources[name] = identity(path)
    return dict(abi=identity(ABI), contract=abi, sources=sources,
                adaptation='public ELF symbol name only')


def build(output, args, original):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-timer-build.v1', status='COMPILING',
        output=str(output), runtime_qualified=False, actual_guest_executions=0,
        host_privileged_execution=False, mixed_profile_prelink_claimed=False,
        full_linux_acceptance='HOLD', exports=EXPORTS, standalone={})
    try:
        binding = source_binding()
        directories = {'kernel': Path(args.kernel_compiler_dir).resolve(),
                       'irq': Path(args.irq_compiler_dir).resolve()}
        compilers = {name: directory / 'compiler-rebuilt-2' for name, directory in directories.items()}
        qualifications = {'kernel': standalone.kernel.validate_compiler(directories['kernel']),
                          'irq': irq_bootstrap.validate_compiler(directories['irq'])}
        assert qualifications['kernel'] == original['toolchains']['kernel']
        assert identity(compilers['kernel']) == original['compiler_identities']['kernel']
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
            compilers={name: identity(path) for name, path in compilers.items()},
            compiler_qualifications=qualifications,
            tools={name: identity(path) for name, path in tools.items()})
        for name, (relative, export, profile, _, _) in ENTRIES.items():
            row = standalone._compile_standalone(output / name, (ROOT / relative).read_bytes(),
                                                compilers[profile], export, tools)
            row.update(original_source=identity(ROOT / relative), original_source_relative=relative,
                       source_body_unchanged=True, runtime_qualified=False, compiler_profile=profile)
            report['standalone'][name] = row
        irq_lock = json.loads(irq_bootstrap.LOCK.read_bytes())
        assert report['standalone']['irq_entry']['native']['sha256'] == irq_lock['terminal_elf_sha256']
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
    assert built['schema'] == 'heptakernel.disk-init-timer-build.v1'
    assert built['status'] in ('COMPILING', 'COMPILED')
    assert built['binding'] == source_binding()
    assert built['exports'] == EXPORTS and set(built['standalone']) == set(ENTRIES)
    assert built['compilers']['kernel'] == original['compiler_identities']['kernel']
    assert built['compiler_qualifications']['kernel'] == original['toolchains']['kernel']
    for name, row in built['compilers'].items():
        assert identity(row['path']) == row
        validate = standalone.kernel.validate_compiler if name == 'kernel' else irq_bootstrap.validate_compiler
        assert validate(Path(row['path']).parent) == built['compiler_qualifications'][name]
    for name, row in built['tools'].items():
        assert row == original['tools'][name] and identity(row['path']) == row
    output = Path(built['output'])
    assert set(built['source_inputs']) == {str(path) for path in source_paths()}
    for name, row in built['source_inputs'].items():
        assert identity(name) == row
        retained = output / 'inputs' / Path(name).relative_to(ROOT)
        assert sha(retained.read_bytes()) == row['sha256']
    for name, (relative, export, profile, _, _) in ENTRIES.items():
        row = built['standalone'][name]
        assert row['original_source_relative'] == relative
        assert identity(ROOT / relative) == row['original_source']
        assert Path(row['source']['path']).read_bytes() == (ROOT / relative).read_bytes()
        for key in ('source', 'native', 'compiler'):
            assert identity(row[key]['path']) == row[key]
        assert row['compiler'] == built['compilers'][profile] and row['compiler_profile'] == profile
        assert row['export'] == export and row['empty_path_identical_compiles'] == 2
        assert row['adaptation'] == 'public ELF symbol name only' and row['source_body_unchanged']
        raw = Path(row['native']['path']).read_bytes()
        named = Path(row['path']).read_bytes()
        assert sha(named) == row['object_sha256']
        assert standalone.disk.native_binding(raw, named, export) == row['native_binding']
        for ordinal in range(2):
            assert (Path(row['path']).parent / f'compile-{ordinal}.stdout').read_bytes() == raw
        assert not row['runtime_qualified']
    irq_lock = json.loads(irq_bootstrap.LOCK.read_bytes())
    assert built['standalone']['irq_entry']['native']['sha256'] == irq_lock['terminal_elf_sha256']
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
    assert not built['host_privileged_execution'] and not built['mixed_profile_prelink_claimed']
    assert built['full_linux_acceptance'] == 'HOLD'
    return built
