#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe actual assembler layout and reject changed import-start storage."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start layout qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_import_start_layout as layout


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=layout.sha(raw))


def controls(original, proposed):
    parsed = layout.elf(proposed)
    rows = []

    def reject(name, edit):
        raw = bytearray(proposed)
        edit(raw)
        assert raw != proposed
        try:
            layout.bind_storage_objects(original, bytes(raw))
        except (AssertionError, KeyError, ValueError, struct.error) as error:
            rows.append(dict(name=name, rejected=True, error_type=type(error).__name__,
                mutated_object_sha256=layout.sha(raw), executed=False))
        else:
            raise AssertionError(('storage corruption admitted', name))

    def flip(section, offset):
        at = parsed['sections'][section]['offset'] + offset
        return lambda raw: raw.__setitem__(at, raw[at] ^ 1)

    for label, offset in (('copy-first', 624), ('copy-last', 730), ('outside-before', 623),
            ('outside-after', 731), ('original-runtime', 112), ('original-pmm', 8192),
            ('original-vfs-state', 74208)):
        reject(label, flip('.data', offset))
    reject('canonical-readonly-request', flip('.rodata', parsed['symbols']['import_request']['value']))

    def symbol_value(name, value):
        indices = [i for i, row in enumerate(parsed['records']) if row['name'] == name]
        assert len(indices) == 1
        at = parsed['sections']['.symtab']['offset'] + indices[0] * 24 + 8
        return lambda raw: struct.pack_into('<Q', raw, at, value)

    for name in (layout.CONTROL, layout.COPY, layout.COPY + '_end', layout.CONTROL + '_end',
            'exec_fetch_context_end', 'state', 'system_context', 'boot_stack'):
        reject('symbol-' + name, symbol_value(name, parsed['symbols'][name]['value'] + 1))
    reject('oversized-control-spans-pmm-and-state', symbol_value(layout.CONTROL + '_end', 83232))
    copy_record = next(i for i, row in enumerate(parsed['records']) if row['name'] == layout.COPY)
    copy_section_at = parsed['sections']['.symtab']['offset'] + copy_record * 24 + 6
    reject('copy-symbol-in-wrong-section', lambda raw: struct.pack_into('<H', raw,
        copy_section_at, parsed['sections']['.rodata']['index']))

    header = struct.unpack_from('<Q', proposed, 40)[0]
    for name, section, field, fmt, value in (
            ('data-not-writable', '.data', 8, '<Q', 2),
            ('data-shorter', '.data', 32, '<Q', parsed['sections']['.data']['size'] - 1),
            ('data-alignment', '.data', 48, '<Q', 1),
            ('bss-extent', '.bss', 32, '<Q', parsed['sections']['.bss']['size'] + 4096),
            ('bss-file-backed', '.bss', 4, '<I', 1),
            ('canonical-rodata-writable', '.rodata', 8, '<Q', 3)):
        at = header + parsed['sections'][section]['index'] * 64 + field
        reject(name, lambda raw, at=at, fmt=fmt, value=value: struct.pack_into(fmt, raw, at, value))
    for section in ('.rela.data', '.rela.rodata'):
        at = parsed['sections'][section]['offset'] + 16
        prior = struct.unpack_from('<q', proposed, at)[0]
        reject(section + '-pointer-addend', lambda raw, at=at, prior=prior:
            struct.pack_into('<q', raw, at, prior + 1))
    site = parsed['symbols']['import_start_arguments_site']['value']
    returned = parsed['symbols']['import_start_call_return']['value']
    snapshot = parsed['symbols']['snapshot_arguments_site']['value']
    snapshot_returned = parsed['symbols']['snapshot_call_return']['value']
    for name, at in (('disk-address', site + 1), ('disk-length', site + 6),
            ('control-length', site + 18), ('state-length', site + 31),
            ('result-width', returned), ('result-predicate', returned + 4),
            ('result-failure-target', returned + 5), ('snapshot-length', snapshot + 13),
            ('snapshot-status-width', snapshot_returned)):
        reject(name, flip('.text.boot', at))
    reject('wrong-next-stage-boundary', symbol_value('import_start_guard_return',
        parsed['symbols']['import_start_guard_return']['value'] + 1))
    relocs = layout.relocation_rows(parsed, '.rela.text.boot')
    for name, displacement in (('control-root-relocation', 13), ('state-root-relocation', 25)):
        index = next(i for i, row in enumerate(relocs) if row['offset'] == site + displacement)
        at = parsed['sections']['.rela.text.boot']['offset'] + index * 24 + 16
        value = struct.unpack_from('<q', proposed, at)[0]
        reject(name, lambda raw, at=at, value=value: struct.pack_into('<q', raw, at, value + 1))
    call = parsed['symbols']['import_start_call_site']['value']
    index = next(i for i, row in enumerate(relocs) if row['offset'] == call + 1)
    target = next(i for i, row in enumerate(parsed['records']) if row['name'] == 'native_vfs_snapshot')
    at = parsed['sections']['.rela.text.boot']['offset'] + index * 24 + 8
    reject('wrong-coordinator-call-target', lambda raw: struct.pack_into('<Q', raw, at, (target << 32) | 4))
    assert len(rows) == 39
    return rows


def run(output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.import-start-layout-object-qualification.v1', status='FAIL',
        output=str(output), assembler_invocations=0, hia_object_compiles=0,
        native_entries=0, guest_executions=0, runtime_qualified=False,
        full_runtime_stack_proof=False, full_linux_acceptance='HOLD')
    try:
        before = (ROOT / 'arch/x86_64/disk_init_boot.S').read_bytes()
        after = layout.derive(before)
        assert layout.restore(after) == before
        report['source_derivation'] = dict(base_commit=layout.BASE_COMMIT,
            original_source_sha256=layout.sha(before), proposed_source_sha256=layout.sha(after),
            exact_inverse_transformation=True, original_call_sites=34, proposed_call_sites=33)
        report['source_inputs'] = {str(path.relative_to(ROOT)): identity(path) for path in (
            ROOT / 'arch/x86_64/disk_init_boot.S', Path(layout.__file__), Path(__file__),
            ROOT / 'tests/hia_link_scalar_support.py', ROOT / 'compatibility/disk-init-memory-admit-abi.json',
            ROOT / 'src/disk_init_memory_admit.hepta', ROOT / 'compatibility/disk-init-paging-start-abi.json',
            ROOT / 'src/disk_init_paging_start.hepta')}
        assembler = Path(shutil.which('as') or '').resolve()
        report['assembler'] = identity(assembler)
        commands = []
        for name, source in (('original', before), ('proposal', after)):
            path = output / (name + '.S')
            path.write_bytes(source)
            argv = [str(assembler), '--64', '-o', str(output / (name + '.o')), str(path)]
            start = time.monotonic()
            done = subprocess.run(argv, capture_output=True, timeout=60)
            report['assembler_invocations'] += 1
            (output / (name + '.stdout')).write_bytes(done.stdout)
            (output / (name + '.stderr')).write_bytes(done.stderr)
            commands.append(dict(argv=argv, exit_code=done.returncode, elapsed_seconds=time.monotonic() - start,
                stdout=identity(output / (name + '.stdout')), stderr=identity(output / (name + '.stderr'))))
            assert done.returncode == 0 and done.stdout == done.stderr == b''
        original, proposed = (output / 'original.o').read_bytes(), (output / 'proposal.o').read_bytes()
        bound = layout.bind_storage_objects(original, proposed)
        negative = controls(original, proposed)
        assert identity(assembler) == report['assembler']
        for name, row in report['source_inputs'].items():
            assert identity(ROOT / name) == row
        report.update(status='PASS_OBJECT_LAYOUT_ONLY', commands=commands, storage=bound,
            controls=negative, refused_controls=len(negative), prior_gap_contracts=layout.prior_gap_contracts(),
            original_object=identity(output / 'original.o'), proposed_object=identity(output / 'proposal.o'),
            original_storage_offsets_unchanged=True, source_inputs_unchanged=True,
            changed_image_executions=0, whole_runtime_binding_pending=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run(args.output)
    print(json.dumps(dict(status=report['status'], assembler_invocations=report['assembler_invocations'],
        refused_controls=report['refused_controls'], preserved_storage_symbols=report['storage']['original_storage_symbols_preserved'],
        hia_object_compiles=0, native_entries=0, guest_executions=0, runtime_qualified=False), sort_keys=True))


if __name__ == '__main__':
    main()
