#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Assemble and compare import-start transport and unchanged resident storage.

The two objects and the changed decoded controls are never executed. This is
preparation for the complete native inventory, linked-image and guest gates.
"""
from __future__ import annotations
import argparse
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start bootstrap qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_import_start_boot as author
from hia_link_scalar_support import elf


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def relocations(parsed, section):
    rows = [row for row in parsed['sections'].values()
            if row['type'] == 4 and row['info'] == parsed['sections'][section]['index']]
    assert len(rows) == 1
    return [(at, info & 0xffffffff, addend, parsed['records'][info >> 32])
            for at, info, addend in struct.iter_unpack('<QQq', rows[0]['data'])]


def normalize_resident_relocations(parsed, section, common_names):
    sections = {row['index']: name for name, row in parsed['sections'].items()}
    normalized = []
    for at, kind, addend, symbol in relocations(parsed, section):
        if symbol['section'] == 0:
            target = ('external', symbol['name'], addend)
        elif symbol['info'] & 15 == 3:
            target_section = sections[symbol['section']]
            if target_section == '.text.boot':
                assert kind == 1
                names = sorted(name for name in common_names if
                    parsed['symbols'][name]['section'] == symbol['section'] and
                    parsed['symbols'][name]['value'] == symbol['value'] + addend)
                assert names, ('unbound resident code pointer', at, addend)
                target = ('code-symbols', tuple(names))
            else:
                target = ('section', target_section, symbol['value'] + addend)
        else:
            target = ('symbol', symbol['name'], addend)
        normalized.append((at, kind, target))
    return normalized


def validate(original, candidate):
    old, new = original['sections'], candidate['sections']
    before, after = original['symbols'], candidate['symbols']
    for name in ('.data', '.rodata', '.bss', '.multiboot'):
        for field in ('type', 'flags', 'size', 'alignment'):
            assert old[name][field] == new[name][field], ('resident section changed', name, field)
    for name in ('.rodata', '.multiboot'):
        assert old[name]['data'] == new[name]['data'], ('read-only bytes changed', name)
    resident = {old[name]['index'] for name in ('.data', '.rodata', '.bss', '.multiboot')}
    retained = {name: row for name, row in before.items() if row['section'] in resident}
    assert retained and all(after.get(name) == row for name, row in retained.items()), 'resident symbol moved'
    canonical_at = before['import_request']['value']
    canonical_end = before['import_request_end']['value']
    canonical = old['.rodata']['data'][canonical_at:canonical_end]
    first, second = b'/vfs/alpha.bin', b'/vfs/beta.bin'
    expected = struct.pack('<QQ', 32 + len(first), 32 + len(second))
    expected += struct.pack('<QQQQ', 1, 0, 0, len(first)) + first
    expected += struct.pack('<QQQQ', 1, 0, 0, len(second)) + second
    assert canonical == expected and len(canonical) == 107
    root = after['exec_fetch_context']['value']
    copied, copied_end = (after[name]['value'] for name in ('import_start_request', 'import_start_request_end'))
    assert after['import_start_request']['section'] == new['.data']['index']
    assert copied == after['exec_fetch_context_end']['value'] == root + 512
    assert copied_end == after['import_start_control_end']['value'] == root + 619
    assert copied_end < after['system_context']['value']
    assert old['.data']['data'][copied:copied_end] == bytes(107), 'copy is not confined to original padding'
    assert new['.data']['data'][copied:copied_end] == canonical, 'request copy differs'
    assert old['.data']['data'][:copied] == new['.data']['data'][:copied]
    assert old['.data']['data'][copied_end:] == new['.data']['data'][copied_end:], 'other data bytes changed'
    common = set(before) & set(after)
    for section in ('.data', '.rodata'):
        assert normalize_resident_relocations(original, section, common) == normalize_resident_relocations(candidate, section, common)
    assert not any(copied <= at < copied_end for at, _, _, _ in relocations(candidate, '.data'))
    state = after['state']['value']
    assert copied_end <= state and state + 9024 <= new['.data']['size']
    text = new['.text.boot']['data']
    site, called, returned, guarded = (after[name]['value'] for name in (
        'import_start_arguments_site', 'import_start_call_site',
        'import_start_call_return', 'import_start_guard_return'))
    arguments = b'\xbf' + struct.pack('<I', 0x800000) + b'\xbe' + struct.pack('<I', 4194304)
    arguments += b'\x48\x8d\x15' + bytes(4) + b'\xb9' + struct.pack('<I', 619)
    arguments += b'\x4c\x8d\x05' + bytes(4) + b'\x41\xb9' + struct.pack('<I', 9024)
    assert text[site:called] == arguments and called == site + 35, 'six argument words changed'
    assert text[called:returned] == b'\xe8' + bytes(4) and returned == called + 5
    assert text[returned:guarded] == b'\x48\x85\xc0\x0f\x85' + struct.pack('<i', after['fatal_status']['value'] - guarded)
    assert guarded == after['import_guard_return']['value'] == returned + 9
    snapshot = after['snapshot_call_return']['value']
    assert after['snapshot_guard_return']['value'] == site == snapshot + 9
    assert text[snapshot:site] == b'\x48\x85\xc0\x0f\x85' + struct.pack('<i', after['fatal_status']['value'] - site)
    region = [(at, kind, addend, symbol) for at, kind, addend, symbol in relocations(candidate, '.text.boot')
              if site <= at < guarded]
    assert len(region) == 3
    assert [(at-site, kind, addend) for at, kind, addend, _ in region] == [(13, 2, root-4), (25, 2, state-4), (36, 4, -4)]
    assert all(symbol['section'] == new['.data']['index'] and symbol['info'] == 3 for *_, symbol in region[:2])
    assert region[-1][3]['section'] == 0 and region[-1][3]['name'] == 'native_disk_init_import_start'
    def calls(parsed):
        code = parsed['sections']['.text.boot']['data']
        return [symbol['name'] for at, kind, addend, symbol in relocations(parsed, '.text.boot')
                if kind == 4 and addend == -4 and code[at-1] == 0xe8]
    old_calls, new_calls = calls(original), calls(candidate)
    assert len(old_calls) == 25 and len(new_calls) == 24
    expected_calls = list(old_calls)
    index = expected_calls.index('native_disk_init_import_prepare')
    assert expected_calls[index:index+2] == ['native_disk_init_import_prepare', 'ext2_vfs_import']
    expected_calls[index:index+2] = ['native_disk_init_import_start']
    assert new_calls == expected_calls
    assert Counter(new_calls)['native_disk_init_import_start'] == 1
    changed = [i for i, (a, b) in enumerate(zip(old['.data']['data'], new['.data']['data'], strict=True)) if a != b]
    return dict(preserved_resident_symbols=len(retained), data_bytes=new['.data']['size'],
        rodata_bytes=new['.rodata']['size'], bss_bytes=new['.bss']['size'],
        runtime_root_section_offset=root, control_end_section_offset=copied_end,
        request_copy_section_interval=[copied, copied_end], copied_request_bytes=107,
        changed_data_bytes=len(changed), changed_data_offsets=changed,
        original_assembly_calls=25, derived_assembly_calls=24,
        canonical_rodata_bytes_preserved=True, resident_relocations_preserved=True,
        complete_original_resident_symbol_offsets_preserved=True,
        both_full64_status_guards_bound=True, six_machine_arguments_bound=True)


def run(output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-import-start-bootstrap-assembly.v1', status='FAIL',
        native_executions=0, guest_executions=0, changed_image_executions=0,
        default_runtime_selected=False, runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        source_paths = {Path(__file__).resolve(), ROOT/'tests/hia_link_scalar_support.py'}
        module = author
        while module is not None:
            source_paths.add(Path(module.__file__).resolve())
            for attr in ('ORIGINAL', 'TARGET'):
                value = getattr(module, attr, None)
                if isinstance(value, Path): source_paths.add(value)
            module = getattr(module, 'previous', None)
        frozen = {path: path.read_bytes() for path in sorted(source_paths)}
        sources = {str(path.relative_to(ROOT)): dict(path=str(path), bytes=len(raw),
                   sha256=hashlib.sha256(raw).hexdigest()) for path, raw in frozen.items()}
        derivation = author.check()
        assert hashlib.sha256(frozen[author.ORIGINAL]).hexdigest() == author.ORIGINAL_SHA256
        assert hashlib.sha256(frozen[author.TARGET]).hexdigest() == derivation['derived_sha256']
        for path, raw in frozen.items():
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        assembler = Path(shutil.which('as')).resolve()
        tools = dict(assembler=identity(assembler))
        objects, object_ids, commands = {}, {}, []
        report.update(source_inputs=sources, commands=commands)
        for name, source in (('original', author.ORIGINAL), ('candidate', author.TARGET)):
            snapshot = output / (name + '.S')
            snapshot.write_bytes(frozen[source])
            target = output / (name + '.o')
            command = [str(assembler), '--64', '-o', str(target), str(snapshot)]
            completed = subprocess.run(command, capture_output=True, timeout=30)
            (output / (name + '.stdout')).write_bytes(completed.stdout)
            (output / (name + '.stderr')).write_bytes(completed.stderr)
            commands.append(dict(command=command, returncode=completed.returncode,
                source=identity(snapshot), stdout=identity(output/(name+'.stdout')),
                stderr=identity(output/(name+'.stderr'))))
            assert completed.returncode == 0, completed.stderr.decode(errors='replace')
            raw = target.read_bytes()
            object_ids[name] = dict(path=str(target), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
            assert struct.unpack_from('<HH', raw, 16) == (1, 62)
            objects[name] = elf(raw)
        result = validate(objects['original'], objects['candidate'])
        controls = []
        def reject(name, mutate):
            changed = copy.deepcopy(objects['candidate'])
            mutate(changed)
            try:
                validate(objects['original'], changed)
            except AssertionError as error:
                controls.append(dict(name=name, status='REJECT', reason=str(error), executed=False))
            else:
                raise AssertionError(('decoded control accepted', name))
        def byte(parsed, section, at):
            raw = bytearray(parsed['sections'][section]['data']);raw[at] ^= 1
            parsed['sections'][section]['data'] = bytes(raw)
        symbols = objects['candidate']['symbols']
        reject('request-copy-byte', lambda p: byte(p, '.data', symbols['import_start_request']['value']+1))
        reject('data-byte-outside-copy', lambda p: byte(p, '.data', symbols['exec_fetch_context']['value']+8))
        reject('canonical-readonly-request', lambda p: byte(p, '.rodata', symbols['import_request']['value']))
        reject('original-state-symbol-offset', lambda p: p['symbols']['state'].__setitem__('value', symbols['state']['value']+8))
        reject('control-root-length', lambda p: byte(p, '.text.boot', symbols['import_start_arguments_site']['value']+17))
        reject('full-width-result-guard', lambda p: byte(p, '.text.boot', symbols['import_start_call_return']['value']))
        reject('request-copy-end', lambda p: p['symbols']['import_start_request_end'].__setitem__('value', symbols['import_start_request_end']['value']+1))
        assert len(controls) == 7 and identity(assembler) == tools['assembler']
        assert author.check() == derivation
        for path, raw in frozen.items():
            assert path.read_bytes() == raw
            assert (output/'inputs'/path.relative_to(ROOT)).read_bytes() == raw
        for name, source in (('original', author.ORIGINAL), ('candidate', author.TARGET)):
            assert (output/(name+'.S')).read_bytes() == frozen[source]
            assert identity(output/(name+'.o')) == object_ids[name]
        for command in commands:
            for field in ('source', 'stdout', 'stderr'):
                assert identity(command[field]['path']) == command[field]
        report.update(status='PASS', derivation=derivation, assembly=result,
            tools=tools, commands=commands, source_inputs=sources, controls=controls,
            rejected_controls=7, assembled_objects=2,
            objects=object_ids, complete_frozen_source_bytes_rechecked=True,
            assembled_source_hashes_match_derivation=True,
            original_providers_linked=False, complete_runtime_stack_proof_required=True,
            complete_linked_image_physical_binding_required=True)
    except BaseException as error:
        report.update(error=repr(error));raise
    finally:
        (output/'report.json').write_text(json.dumps(report, indent=2, sort_keys=True)+'\n')
    return report


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    result=run(parser.parse_args().output)
    print(json.dumps({name:result[name] for name in ('status','assembled_objects','rejected_controls',
        'native_executions','guest_executions','runtime_qualified')}, sort_keys=True))
