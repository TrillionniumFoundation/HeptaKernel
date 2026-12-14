#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inspect caller-local frames without inventing bounds for unresolved imports.

The unchanged canonical Analyzer is used only for local call closures with no
external dependency. Every other entry remains unbounded until the real mixed
provider graph is linked. This module does not load or call any native object.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS caller frame inspection requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
from hia_link_scalar_support import elf
import check_disk_init_boot_stack as stack
import disk_init_tls_dispatch_build_support as native
decode, direct_target = stack.decode, stack.direct_target

sha = lambda raw: hashlib.sha256(raw).hexdigest()
SCALARS = {'u64', 'usize', 'u32', 'u8', 'bool', 'u16', 'i8', 'i16', 'i32', 'i64', 'isize', 'unit'}


def source_shapes(source):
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
        assert len(params) <= 32 and len(results) <= 1 and all(t in SCALARS for t in results)
        names = [name for name, _ in params]
        for line in body.splitlines():
            block = re.fullmatch(r'block [A-Za-z_][A-Za-z_0-9]*\(([^)]*)\)', line)
            assignment = re.match(r'^  ([A-Za-z_][A-Za-z_0-9]*:[A-Za-z_][A-Za-z_0-9]*(?:,[A-Za-z_][A-Za-z_0-9]*:[A-Za-z_][A-Za-z_0-9]*)*) = ', line)
            if block:
                declared = [piece.split(':') for piece in block[1].split(',') if piece]
                assert len(declared) <= 32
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


def inspect(raw, source, *, objdump=None):
    compact = False
    functions, exports = source_shapes(source)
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
    scratch, result_offset = (80, 64) if compact else (576, 512)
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
        expected = sorted(row['source_calls'])
        observed = sorted(call['target'] for call in calls + external_calls
                          if call['caller'] == row['name'] and call.get('kind') != 'export')
        assert observed == expected, ('complete call inventory', row['name'], observed, expected)
    assert len([row for row in calls if row['kind'] == 'export']) == len(exports)
    assert len(external_calls) == len(external)
    return dict(schema='heptakernel.disk-init-tls-caller-native-frames.v1', compact_layout=False,
        object_sha256=sha(raw), source_sha256=sha(source), complete_text_sha256=sha(text),
        complete_text_bytes=len(text), functions=private, exports=wrappers,
        direct_calls=calls, external_calls=external_calls, scratch_bytes=scratch,
        private_result_offset=result_offset, export_result_bytes=16 if compact else 64,
        complete_instruction_coverage=True, whole_runtime_stack_proved=False)


CANONICAL_SHA256 = 'bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37'
SCHEMA = 'heptakernel.disk-init-tls-caller-local-stack.v1'


def source_paths():
    return set(native.source_paths()) | {Path(__file__).resolve(),
        Path(stack.__file__).resolve(), stack.POLICY}


def observe(caller):
    raw, parsed, admitted = native.inspect_caller(caller)
    source = native.SOURCE.read_bytes()
    assert sha(source) == native.SOURCE_SHA256
    decoder = Path(shutil.which('objdump') or '').resolve()
    assert decoder.is_file()
    decoder_before = native.identity(decoder)
    checker_before = native.identity(Path(stack.__file__).resolve())
    assert checker_before['sha256'] == CANONICAL_SHA256
    policy = stack.load_policy()
    assert policy['minimum_capacity_multiple'] == 3
    assert policy['additional_reserve_bytes'] == 4096
    assert policy['separate_stack_bytes'] == dict(fault=16384, syscall=262144, irq=262144)
    local = inspect(raw, source, objdump=decoder)
    assert len(local['functions']) == 32 and set(local['exports']) == set(native.EXPORTS)
    assert len(local['external_calls']) == 7
    assert {row['target'] for row in local['external_calls']} == set(native.IMPORTS)
    by_name = {row['name']: row for row in local['functions']}
    graph = {name: set() for name in by_name}
    external = {name: set() for name in by_name}
    for row in local['direct_calls']:
        if row['kind'] == 'private':
            graph[row['caller']].add(row['target'])
    for row in local['external_calls']:
        external[row['caller']].add(row['target'])
    pending = set(by_name)
    closed = set()
    while True:
        added = {name for name in pending if not external[name] and graph[name] <= closed}
        if not added:
            break
        closed.update(added)
        pending.difference_update(added)
    def dependencies(start):
        reached, imports, active = set(), set(), set()
        def visit(name):
            assert name not in active, ('recursive caller-local graph', name)
            if name in reached:
                return
            active.add(name)
            imports.update(external[name])
            for child in graph[name]:
                visit(child)
            active.remove(name)
            reached.add(name)
        visit(start)
        return sorted(imports)
    unresolved = {name: dependencies(name) for name in sorted(pending)}
    assert unresolved and all(unresolved.values())
    text = parsed['sections']['.text']['data']
    instructions = decode(text, 0, decoder)
    spans = sorted((row['start'], row['end']) for row in
        [*local['functions'], *local['exports'].values()])
    assert spans[0][0] == 0 and spans[-1][1] == len(text)
    assert all(a[1] == b[0] for a, b in zip(spans, spans[1:]))
    analyzer = stack.Analyzer(instructions, spans, {}, -1, 65536)
    entries = {name: by_name[name]['start'] for name in sorted(closed)}
    entries.update({'export:' + name: row['start'] for name, row in local['exports'].items()
                    if name in closed})
    assert entries and 'export:native_disk_init_tls_complete' in entries
    bounds = {}
    for name, address in entries.items():
        bound = analyzer.function(address)
        assert bound['return_sites'] > 0
        required = 3 * (8 + bound['bytes']) + 4096
        assert required <= 65536
        bounds[name] = dict(address=address, bytes=bound['bytes'],
            caller_return_bytes=8, required_stack_bytes=required, detail=bound)
    assert not analyzer.handoff_sites
    assert not analyzer.decoded_reachable & {call['at'] for call in local['external_calls']}
    assert native.inspect_caller(caller)[0] == raw
    assert native.SOURCE.read_bytes() == source
    assert native.identity(decoder) == decoder_before
    assert native.identity(Path(stack.__file__).resolve()) == checker_before
    return dict(schema=SCHEMA, status='LOCAL_CLOSURES_BOUND',
        object=native.identity(caller['path']), source=native.identity(native.SOURCE),
        native_metadata=admitted, native_frames=local,
        decoder=decoder_before, canonical_checker=checker_before,
        canonical_policy=native.identity(stack.POLICY),
        closed_private_functions=sorted(closed), closed_entries=bounds,
        open_function_import_dependencies=unresolved,
        decoded_instructions=len(instructions), instruction_bytes=len(text),
        local_call_closure_entries_analyzed=len(bounds),
        external_import_stack_costs_assumed_zero=False,
        unresolved_external_imports=sorted(native.IMPORTS),
        complete_caller_transitive_bound_available=False,
        standalone_transitive_stack_proof=False, whole_image_stack_proof=False,
        mixed_contract_linking_qualified=False, runtime_qualified=False,
        default158_qualified=False, subject_calls=0, privileged_calls=0,
        guest_boots=0, modified_object_or_image_execution=0,
        all_inputs_reread=True, full_linux_acceptance='HOLD')


def qualify(native_report, output):
    native_report, output = Path(native_report).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL')
    try:
        report = json.loads(native_report.read_bytes())
        native.verify(report)
        before = {str(path.relative_to(ROOT)): native.identity(path)
                  for path in sorted(source_paths())}
        result = observe(report['caller'])
        result['output'] = str(output)
        result['native_report'] = native.identity(native_report)
        result['source_inputs'] = before
        result['python'] = native.identity(Path(sys.executable).resolve())
        for relative, receipt in before.items():
            raw = (ROOT / relative).read_bytes()
            assert len(raw) == receipt['bytes'] and sha(raw) == receipt['sha256']
            target = output / 'inputs' / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            assert target.read_bytes() == raw
        assert before == {str(path.relative_to(ROOT)): native.identity(path)
                          for path in sorted(source_paths())}
        native.verify(report)
        result['artifacts'] = {str(path.relative_to(output)): native.identity(path)
            for path in sorted(output.rglob('*')) if path.is_file()}
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        native.write_json(output / 'report.json', result)
    return result


def verify(report):
    assert report['schema'] == SCHEMA and report['status'] == 'LOCAL_CLOSURES_BOUND'
    native_path = Path(report['native_report']['path'])
    assert native.identity(native_path) == report['native_report']
    component = json.loads(native_path.read_bytes())
    native.verify(component)
    expected = observe(component['caller'])
    assert {name: report[name] for name in expected} == expected
    assert report['source_inputs'] == {str(path.relative_to(ROOT)): native.identity(path)
        for path in sorted(source_paths())}
    assert report['python'] == native.identity(Path(sys.executable).resolve())
    output = Path(report['output']).resolve()
    for relative, receipt in report['source_inputs'].items():
        raw = (output / 'inputs' / relative).read_bytes()
        assert len(raw) == receipt['bytes'] and sha(raw) == receipt['sha256']
        assert raw == (ROOT / relative).read_bytes()
    inventory = {str(path.relative_to(output)): native.identity(path)
        for path in sorted(output.rglob('*')) if path.is_file() and path != output / 'report.json'}
    assert inventory == report['artifacts']
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = qualify(args.native_report, args.output)
    print(json.dumps(dict(status=report['status'], object_sha256=report['object']['sha256'],
        local_closed_entries=report['local_call_closure_entries_analyzed'],
        unresolved_external_imports=report['unresolved_external_imports'],
        complete_caller_transitive_bound_available=False, subject_calls=0,
        privileged_calls=0, guest_boots=0), sort_keys=True))


if __name__ == '__main__':
    main()
