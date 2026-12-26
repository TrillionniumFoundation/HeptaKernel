#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-bound frame and direct-call observations for compact qualification.

This observer decodes complete object text and binds exact native prologues,
public wrappers and private call result transport. It does not replace the
ordinary native prelink gate or the runtime's whole-image stack proof.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import re
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Compact frame inspection requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
from hia_link_scalar_support import elf
from check_disk_init_boot_stack import decode, direct_target

sha = lambda raw: hashlib.sha256(raw).hexdigest()
SCALARS = {'u64', 'usize', 'u32', 'u8', 'bool', 'u16', 'i8', 'i16', 'i32', 'i64', 'isize', 'unit'}


def source_shapes(source, *, slots=4):
    assert type(slots) is int and slots in (4, 12, 14)
    if slots in (12, 14):
        assert source.startswith(f'hia-asm.v1 hepta.hia.program.compact{slots}.v1 selfhost_elf\n'.encode())
    text = source.decode()
    exported = re.findall(r'^exports\(([^)]*)\)$', text, re.M)
    assert len(exported) == 1
    exports = exported[0].split(',')
    definitions = list(re.finditer(
        r'^fn ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\(([^)]*)\)\n',
        text, re.M))
    assert definitions and len({row[1] for row in definitions}) == len(definitions)
    functions = []
    for index, match in enumerate(definitions):
        end = definitions[index + 1].start() if index + 1 < len(definitions) else len(text)
        body = text[match.end():end]
        assert body.rstrip().endswith('\nend')
        params = [piece.split(':') for piece in match[2].split(',') if piece]
        results = match[3].split(',') if match[3] else []
        assert len(params) <= (4 if match[1] in exports else slots) and len(results) <= 1 and all(t in SCALARS for t in results)
        names = [name for name, _ in params]
        for line in body.splitlines():
            block = re.fullmatch(r'block [A-Za-z_][A-Za-z_0-9]*\(([^)]*)\)', line)
            assignment = re.match(r'^  ([A-Za-z_][A-Za-z_0-9]*:[A-Za-z_][A-Za-z_0-9]*(?:,[A-Za-z_][A-Za-z_0-9]*:[A-Za-z_][A-Za-z_0-9]*)*) = ', line)
            if block:
                declared = [piece.split(':') for piece in block[1].split(',') if piece]
                assert len(declared) <= slots
                names.extend(name for name, _ in declared)
            if assignment:
                declared = [piece.split(':') for piece in assignment[1].split(',')]
                assert len(declared) <= 1
                names.extend(name for name, _ in declared)
        # The pinned producer interns complete identifier spellings in first-use
        # order, including names such as v100; their decimal suffix is not a slot.
        unique = list(dict.fromkeys(names))
        functions.append(dict(name=match[1], parameters=[t for _, t in params],
            results=results, variables=len(unique), maximum_variable=max(0, len(unique) - 1),
            source_calls=re.findall(r' = call\([^\n]*\) \{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}', body)))
    assert len(set(exports)) == len(exports) and set(exports) <= {row['name'] for row in functions}
    return functions, exports


def inspect(raw, source, *, compact, objdump=None, slots=4):
    functions, exports = source_shapes(source, slots=slots)
    parsed = elf(raw)
    assert struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
    text = parsed['sections']['.text']['data']
    instructions = decode(text, 0, objdump or shutil.which('objdump'))
    private, wrappers = [], {}
    for at, instruction in instructions.items():
        if instruction.raw != b'\x55' or text[at:at + 4] != bytes.fromhex('554889e5'):
            continue
        assert instructions[at + 1].raw == bytes.fromhex('4889e5')
        cursor, amount = at + 4, 0
        while cursor in instructions and instructions[cursor].raw[:3] == bytes.fromhex('4881ec'):
            sub = instructions[cursor]
            assert len(sub.raw) == 7
            value = struct.unpack_from('<I', sub.raw, 3)[0]
            next_instruction = instructions[sub.following]
            if next_instruction.raw != bytes.fromhex('488b0424'):
                assert amount == 0
                break
            assert 0 < value <= 4096 and value % 16 == 0
            amount += value
            cursor = next_instruction.following
        if amount:
            assert instructions[cursor].raw == bytes.fromhex('4889b5f8ffffff')
            private.append(dict(start=at, frame_bytes=amount, prologue_end=cursor + 7))
        else:
            names = [name for name in exports if parsed['symbols'][name]['value'] == at]
            assert len(names) == 1
            sub = instructions[at + 4]
            assert sub.raw[:3] == bytes.fromhex('4881ec') and len(sub.raw) == 7
            wrappers[names[0]] = dict(start=at, frame_bytes=struct.unpack_from('<I', sub.raw, 3)[0])
    assert len(private) == len(functions) and set(wrappers) == set(exports)
    scratch, result_offset = ((slots + 1) * 16, slots * 16) if compact else (576, 512)
    for row, shape in zip(private, functions, strict=True):
        row.update(shape)
        expected = (shape['maximum_variable'] + 2) * 16 + scratch
        assert row['frame_bytes'] == expected, ('private-frame', shape['name'], row['frame_bytes'], expected)
    by_name = {row['name']: row for row in private}
    by_start = {row['start']: row for row in private}
    all_starts = sorted([*by_start, *(row['start'] for row in wrappers.values()), len(text)])
    for row in (*private, *wrappers.values()):
        row['end'] = min(at for at in all_starts if at > row['start'])
    for name, row in wrappers.items():
        shape = by_name[name]
        count = len(shape['parameters'])
        expected = (count + (1 if compact else 4)) * 16
        assert row['frame_bytes'] == expected, ('export-frame', name, row['frame_bytes'], expected)
        row.update(parameters=shape['parameters'], results=shape['results'])
    relocation = parsed['sections']['.rela.text']
    assert relocation['type'] == 4 and relocation['stride'] == 24 and relocation['size'] % 24 == 0
    external = {}
    for at in range(0, relocation['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
        assert info & 0xffffffff == 4 and addend == -4
        record = parsed['records'][info >> 32]
        assert record['section'] == 0 and record['name'] and offset not in external
        assert text[offset - 1:offset + 4] == b'\xe8' + bytes(4)
        external[offset] = record['name']
    calls, external_calls = [], []
    for at, instruction in instructions.items():
        if instruction.operation != 'call':
            continue
        assert instruction.raw[:1] == b'\xe8' and len(instruction.raw) == 5
        owners = [row for row in private if row['start'] <= at < row['end']]
        export_owners = [name for name, row in wrappers.items() if row['start'] <= at < row['end']]
        assert len(owners) + len(export_owners) == 1
        if at + 1 in external:
            assert len(owners) == 1
            external_calls.append(dict(caller=owners[0]['name'], target=external[at + 1], at=at))
            continue
        target = direct_target(instruction)
        assert target in by_start, ('unknown direct private target', at, target)
        callee = by_start[target]
        if owners:
            caller = owners[0]
            frame = caller['frame_bytes']
            expected_arguments, expected_result = -frame, -frame + result_offset
            kind, name = 'private', caller['name']
        else:
            name = export_owners[0]; caller = wrappers[name]
            assert callee['name'] == name
            expected_arguments = -caller['frame_bytes']
            expected_result = -16 if compact else -64
            kind = 'export'
        assert text[at - 14:at - 7] == bytes.fromhex('488dbd') + struct.pack('<i', expected_arguments), (
            'argument-area', name, at, expected_arguments)
        assert text[at - 7:at] == bytes.fromhex('488db5') + struct.pack('<i', expected_result), (
            'result-pointer', name, at, expected_result)
        if callee['results']:
            assert text[instruction.following:instruction.following + 7] == (
                bytes.fromhex('488b85') + struct.pack('<i', expected_result)), (
                    'result-read', name, at, expected_result)
        calls.append(dict(kind=kind, caller=name, target=callee['name'], at=at,
            target_at=target, argument_displacement=expected_arguments, result_displacement=expected_result,
            return_slots=len(callee['results'])))
    for row in private:
        expected = sorted(name for name in row['source_calls'] if name != row['name'])
        observed = sorted(call['target'] for call in calls + external_calls
                          if call['caller'] == row['name'] and call.get('kind') != 'export')
        assert observed == expected, ('complete call inventory', row['name'], observed, expected)
    assert len([row for row in calls if row['kind'] == 'export']) == len(exports)
    assert len(external_calls) == len(external)
    return dict(schema='heptakernel.compact-native-frames.v1', compact_layout=compact,
        object_sha256=sha(raw), source_sha256=sha(source), complete_text_sha256=sha(text),
        complete_text_bytes=len(text), functions=private, exports=wrappers,
        direct_calls=calls, external_calls=external_calls, scratch_bytes=scratch,
        private_result_offset=result_offset, export_result_bytes=16 if compact else 64,
        complete_instruction_coverage=True, whole_runtime_stack_proved=False)


def compare(compact_raw, legacy_raw, source, *, objdump=None, slots=4):
    current = inspect(compact_raw, source, compact=True, objdump=objdump, slots=slots)
    old = inspect(legacy_raw, source, compact=False, objdump=objdump, slots=slots)
    reduction = 576 - (slots + 1) * 16
    assert elf(compact_raw)['sections']['.hia.abi']['data'] == elf(legacy_raw)['sections']['.hia.abi']['data']
    assert len(current['functions']) == len(old['functions'])
    for new, previous in zip(current['functions'], old['functions'], strict=True):
        assert new['name'] == previous['name'] and new['frame_bytes'] + reduction == previous['frame_bytes']
    assert set(current['exports']) == set(old['exports'])
    for name, new in current['exports'].items():
        assert new['frame_bytes'] + 48 == old['exports'][name]['frame_bytes']
    return dict(current=current, legacy=old, private_frame_reduction_bytes=reduction,
        export_frame_reduction_bytes=48, ordinary_metadata_identical=True,
        general_tail_forwarding_claimed=False, guest_executions=0)
