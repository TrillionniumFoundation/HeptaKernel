#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Portable, file-only stack proof for the bounded-count directory-copyout fixture.

The supplied graph and linked ELF files are inputs, never executed. The
original stack analyzer and margin policy remain unchanged. This module
checks the assembly transport separately and grants no exception, interrupt,
CPL3, native execution or functional qualification credit.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import struct
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Functional stack proof requires assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_boot_stack as stack
import ext2_dir_owned_count_budget_build_support as caller
import hia_link_scalar_support as object_parser
import virtio_blk_legacy_support as image

identity, sha = stack.identity, stack.sha
STACK_BYTES, BOTTOM_GUARD, ENTRY_DEBT = 262144, 64, 24
EXPORTS = {
    'snapshot': ('native_ext2_snapshot',),
    'owner': ('native_ext2_dir_fd_init', 'native_ext2_dir_fd_open', 'native_ext2_dir_fd_dispatch'),
    'coordinator': ('native_ext2_dir_emit_batch',),
    'linear': ('native_ext2_dir_linear',),
    'directory': ('native_ext2_dir_snapshot',),
    'dirent': ('native_linux_dirent64_batch',),
    'enumeration': ('native_ext2_dir_owned_probe', 'native_ext2_dir_owned_replay'),
    'field': ('native_ext2_dir_owned_field_plan',),
    'plan': ('native_disk_init_usercopy_plan',),
    'ownership': ('native_disk_init_anon_ownership',),
    'terminal': ('native_disk_init_usercopy',),
    'copyout': ('native_ext2_dir_owned_count_budget_begin', 'native_ext2_dir_owned_count_budget_copy'),
}
RENAMED = frozenset(('snapshot', 'terminal'))
SITES = dict(zip(
    ('snapshot', 'fd_init', 'fd_open', 'fd_dispatch', 'begin', 'probe', 'copy', 'replay', 'finalize'),
    ('native_ext2_snapshot', *EXPORTS['owner'], 'native_ext2_dir_owned_count_budget_begin',
     'native_ext2_dir_owned_probe', 'native_ext2_dir_owned_count_budget_copy',
     'native_ext2_dir_owned_replay', 'native_ext2_dir_owned_count_budget_copy'), strict=True))
PROTECTED = frozenset(('rbx', 'ebx', 'bx', 'bl', 'bh',
    *(f'r{n}'+suffix for n in range(12, 16) for suffix in ('', 'd', 'w', 'b'))))


def source_paths():
    """Repository sources used by this file-only proof, for caller snapshots."""
    paths = set(stack.source_paths()) | set(caller.source_paths())
    paths.update((Path(__file__).resolve(), Path(object_parser.__file__).resolve(),
                  Path(image.__file__).resolve()))
    for module in tuple(sys.modules.values()):
        name = getattr(module, '__file__', None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(ROOT) and path.suffix == '.py':
                paths.add(path)
    return sorted(paths)


def _write(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2)+'\n')


def _records(parsed):
    """Read the original contract-one metadata, including symbol associations."""
    raw = parsed['sections']['.hia.abi']['data']
    assert raw[:8] == b'HIALVW01'
    version, count, stride = struct.unpack_from('<3Q', raw, 8)
    assert version == 1 and stride == 320 and len(raw) == 32+320*count
    result = []
    for index in range(count):
        at = 32+index*320
        kind, length, arity, returned, effects = struct.unpack_from('<5Q', raw, at)
        assert kind in (1, 2) and 0 < length <= 128 and 0 < arity <= 6
        parameters = struct.unpack_from('<16Q', raw, at+40)
        assert not any(parameters[arity:])
        name_bytes = raw[at+168:at+296]
        assert not any(name_bytes[length:])
        name = name_bytes[:length].decode('ascii')
        symbol_index, calls, contract = struct.unpack_from('<3Q', raw, at+296)
        symbol = parsed['records'][symbol_index]
        assert contract == 1 and symbol['name'] == name and symbol['info'] == 18 and symbol['other'] == 0
        assert symbol['section'] == (parsed['sections']['.text']['index'] if kind == 2 else 0)
        assert (kind == 2 and calls == 0) or (kind == 1 and symbol['value'] == symbol['size'] == 0)
        words = sum(2 if code in (6, 7) else 1 for code in parameters[:arity])
        assert words <= 6
        result.append(dict(name=name, kind=kind, parameters=list(parameters[:arity]),
            result=returned, effects=effects, calls=calls, contract=contract, register_words=words))
    assert len(result) == len({row['name'] for row in result})
    return result


def _load_objects(graph, output):
    assert graph['status'] == 'COMPILED' and set(graph['objects']) == set(EXPORTS)
    objects, all_records, identities = {}, [], []
    for name, expected_exports in EXPORTS.items():
        row = graph['objects'][name]
        for key in ('object', 'linked_object'):
            assert identity(row[key]['path']) == row[key], ('object identity', name, key)
            identities.append(row[key])
        original = Path(row['object']['path']).read_bytes()
        selected = row['linked_object'] if name in RENAMED else row['object']
        raw = Path(selected['path']).read_bytes()
        parsed = object_parser.elf(raw)
        assert struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
        text = parsed['sections']['.text']
        assert text['flags'] == 6 and text['type'] == 1 and text['data']
        assert all(not section['size'] or not section['flags'] & 2 or section['name'] == '.text'
                   for section in parsed['sections'].values())
        exports = {n: symbol for n, symbol in parsed['symbols'].items()
                   if symbol['info'] == 18 and symbol['section'] == text['index']}
        imports = {n: symbol for n, symbol in parsed['symbols'].items()
                   if symbol['info'] == 18 and symbol['section'] == 0}
        assert set(exports) == set(expected_exports)
        assert {n for n, symbol in parsed['symbols'].items() if symbol['info'] >> 4 == 1} == set(exports) | set(imports)
        assert all(symbol['other'] == 0 and 0 <= symbol['value'] < len(text['data'])
                   for symbol in exports.values())
        if name in RENAMED:
            before = object_parser.elf(original)
            assert before['sections']['.text']['data'] == text['data'] and not imports
            assert before['symbols']['f0']['value'] == exports[expected_exports[0]]['value']
            assert before['symbols']['f0']['size'] == exports[expected_exports[0]]['size']
            assert '.hia.abi' not in parsed['sections'] and '.hia.uabi' not in parsed['sections']
            metadata = []
        else:
            assert raw == original == Path(row['linked_object']['path']).read_bytes()
            metadata = caller.inspect_object(raw)['records'] if name == 'copyout' else _records(parsed)
            assert {record['name'] for record in metadata if record['kind'] == 2} == set(exports)
            assert {record['name'] for record in metadata if record['kind'] == 1} == set(imports)
        snapshot = output / ('object-'+name+'.o')
        snapshot.write_bytes(raw)
        all_records.extend(metadata)
        objects[name] = dict(parsed=parsed, raw=raw, exports=exports, imports=imports,
            metadata=metadata, original=row['object'], selected=selected, snapshot=identity(snapshot))
    assert len(all_records) == 24
    providers = {row['name']: row for row in all_records if row['kind'] == 2}
    bindings = []
    for row in all_records:
        if row['kind'] != 1:
            continue
        if row['name'] == 'native_disk_init_usercopy':
            assert row['contract'] == 4 and row['parameters'] == [6, 6, 7]
            assert (row['result'], row['effects'], row['register_words']) == (1, 30, 6)
            provider = 'original-kernel-tlb-terminal-exact-six-scalars'
        else:
            target = providers[row['name']]
            assert target['contract'] == 1 and not target['effects'] & 16
            assert all(row[key] == target[key] for key in ('parameters', 'result', 'effects', 'register_words'))
            provider = 'ordinary-contract-one'
        bindings.append(dict(name=row['name'], caller_contract=row['contract'], provider=provider))
    assert len(bindings) == 10
    return objects, bindings, identities


def _bind_images(objects, linked, output):
    identities = [linked[key] for key in ('linked', 'image')]
    assert all(identity(row['path']) == row for row in identities)
    raw_images = [Path(row['path']).read_bytes() for row in identities]
    images = [image.elf(raw) for raw in raw_images]
    assert [parsed['bits'] for parsed in images] == [64, 32]
    allocated = lambda parsed: {name: (section['type'], section['address'], section['size'],
        section['flags'], section['data']) for name, section in parsed['sections'].items() if section['flags'] & 2}
    assert allocated(images[0]) == allocated(images[1])
    binding, parsed = linked['binding'], images[0]
    symbols = {name: symbol['value'] for name, symbol in parsed['symbols'].items()}
    assert (symbols['stack'], symbols['stack_top']) == (0x220000, 0x260000)
    assert binding['stack'] == symbols['stack'] and binding['stack_top'] == symbols['stack_top']
    assert binding['stack_top']-binding['stack'] == STACK_BYTES
    assert set(binding['native']) == set(EXPORTS)
    exports = {name: address for row in binding['native'].values() for name, address in row['exports'].items()}
    assert set(exports) == {name for names in EXPORTS.values() for name in names}
    assert all(symbols[name] == address for name, address in exports.items())
    for candidate, raw in zip(images, raw_images, strict=True):
        assert candidate['kind'] == 2 and candidate['entry'] == candidate['symbols']['_start']['value']
        assert all(not section['size'] for section in candidate['sections'].values() if section['type'] in (4, 9))
        segments = [segment for segment in candidate['segments'] if segment['type'] == 1]
        assert len(segments) == 2 and sorted(segment['flags'] for segment in segments) == [5, 6]
        assert all(segment['address'] == segment['physical'] and
                   0x100000 <= segment['address'] < segment['address']+segment['memory_bytes'] <= 0x358000
                   for segment in segments)
        segments.sort(key=lambda segment: segment['address'])
        assert segments[0]['address']+segments[0]['memory_bytes'] <= segments[1]['address']
        for section in candidate['sections'].values():
            if not section['flags'] & 2 or not section['size']:
                continue
            matching = [segment for segment in segments if segment['address'] <= section['address'] and
                        section['address']+section['size'] <= segment['address']+segment['memory_bytes']]
            assert len(matching) == 1
            segment = matching[0]
            assert bool(section['flags'] & 1) == bool(segment['flags'] & 2)
            assert not section['flags'] & 4 or segment['flags'] & 1
            if section['type'] != 8:
                at = segment['offset']+section['address']-segment['address']
                assert at+section['size'] <= segment['offset']+segment['file_bytes']
                assert raw[at:at+section['size']] == section['data']
    spans, edges, rows, ordinary_metadata = [], [], [], []
    for name, obj in objects.items():
        loaded, original = binding['native'][name], obj['parsed']
        expected = bytearray(original['sections']['.text']['data'])
        base = symbols[EXPORTS[name][0]]-obj['exports'][EXPORTS[name][0]]['value']
        assert base == loaded['text_start'] and len(expected) == loaded['text_bytes']
        assert set(loaded['exports']) == set(EXPORTS[name])
        for exported in EXPORTS[name]:
            before = obj['exports'][exported]
            assert loaded['exports'][exported] == base+before['value']
            for candidate in images:
                after = candidate['symbols'][exported]
                assert (after['value'], after['size']) == (base+before['value'], before['size'])
        relocations = []
        for section in original['sections'].values():
            if section['type'] not in (4, 9) or not section['size']:
                continue
            assert section['name'] == '.rela.text' and section['type'] == 4 and section['stride'] == 24
            assert section['info'] == original['sections']['.text']['index']
            assert section['link'] == original['sections']['.symtab']['index']
            for at in range(0, section['size'], 24):
                offset, info, addend = struct.unpack_from('<QQq', section['data'], at)
                target = original['records'][info >> 32]['name']
                assert target in obj['imports'] and info & 0xffffffff == 4 and addend == -4
                assert 1 <= offset <= len(expected)-4 and expected[offset-1:offset+4] == b'\xe8\0\0\0\0'
                displacement = exports[target]+addend-(base+offset)
                assert -(1 << 31) <= displacement < 1 << 31
                struct.pack_into('<i', expected, offset, displacement)
                relocations.append(dict(offset=offset, symbol=target, target=exports[target], displacement=displacement))
                edges.append(dict(object=name, site=base+offset-1, target=exports[target], name=target))
        assert len({row['offset'] for row in relocations}) == len(relocations)
        for record in obj['metadata']:
            if record['kind'] == 1:
                assert sum(row['symbol'] == record['name'] for row in relocations) == record['calls']
        assert relocations == loaded['relocations'] and sha(expected) == loaded['text_sha256']
        for candidate in images:
            assert image.section_bytes_at(candidate, base, len(expected)) == bytes(expected)
        spans.append((base, base+len(expected)))
        rows.append(dict(name=name, original=obj['original'], selected=obj['selected'], snapshot=obj['snapshot'],
            base=base, bytes=len(expected), sha256=sha(expected), relocations=relocations, metadata=obj['metadata']))
        if name not in RENAMED and name != 'copyout':
            ordinary_metadata.append(original['sections']['.hia.abi']['data'])
    assert len(edges) == 10
    spans.sort()
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    begin, end = symbols['__native_text_start'], symbols['__native_text_end']
    assert spans[0][0] == begin and spans[-1][1] == end
    for candidate in images:
        assert candidate['sections']['.hia.abi']['data'] == b''.join(ordinary_metadata)
        assert candidate['sections']['.hia.uabi']['data'] == objects['copyout']['parsed']['sections']['.hia.uabi']['data']
    native = image.section_bytes_at(parsed, begin, end-begin)
    assert binding['complete_native_text'] == dict(address=begin, bytes=len(native), sha256=sha(native))
    (output / 'bound-native-text.bin').write_bytes(native)
    return parsed, symbols, exports, spans, edges, rows, identities


def _transport(instructions, symbols, sites, analyzer):
    assert set(sites) == set(SITES)
    by_site = {row['call_site']: row for row in sites.values()}
    assert len(by_site) == 9
    for label, row in sites.items():
        at = row['call_site']
        instruction = instructions[at]
        assert at == symbols[label+'_call_site'] and row['return_site'] == symbols[label+'_return_site']
        assert row['return_site'] == instruction.following == at+5
        assert row['entry'] == symbols[SITES[label]] == stack.direct_target(instruction)
        assert symbols['invoke'] <= at < symbols['native_return']
    main = [ins for at, ins in instructions.items() if symbols['long_entry'] <= at < symbols['invoke']]
    rsp = [ins for ins in main if ins.operands.split(',', 1)[0] in stack.SP_NAMES and ins.operation not in stack.READ_ONLY]
    assert len(rsp) == 1 and rsp[0].operation == 'mov' and rsp[0].operands == 'rsp,0x260000'
    assert all(ins.operation not in ('call', 'jmp', *stack.CONDITIONAL, 'js', 'jns')
               for ins in main if ins.address < rsp[0].address)
    assert all(ins.operation not in ('push', 'pop', 'pushf', 'popf', 'leave', 'ret', 'iret', 'iretq') for ins in main)
    main_calls = [ins for ins in main if ins.operation == 'call']
    assert all(stack.direct_target(ins) in {symbols[name] for name in ('invoke', 'emit_record', 'emit_final', 'emit_debug')}
               for ins in main_calls)
    invoke_sites = [ins.address for ins in main_calls if stack.direct_target(ins) == symbols['invoke']]
    assert len(invoke_sites) == 7
    observers = [ins for at, ins in instructions.items() if symbols['emit_record'] <= at < symbols['fault64']]
    assert all(ins.operation not in ('push', 'pop', 'pushf', 'popf', 'leave', 'iret', 'iretq') for ins in observers)
    assert all(ins.operation in stack.READ_ONLY or ins.operands.split(',', 1)[0] not in stack.SP_NAMES for ins in observers)
    assert all(stack.direct_target(ins) in (symbols['emit_trace'], symbols['emit_debug'])
               for ins in observers if ins.operation == 'call')
    leaves = [ins for ins in observers if ins.address >= symbols['emit_trace']]
    assert all(ins.operation != 'call' for ins in leaves)
    todo, seen, observed, returns, maximum = [(symbols['invoke'], 8)], {}, {}, 0, 16
    while todo:
        at, debt = todo.pop()
        if at in seen:
            assert seen[at] == debt
            continue
        assert symbols['invoke'] <= at < symbols['emit_record']
        seen[at] = debt
        instruction = instructions[at]
        operation = instruction.operation
        if operation == 'call':
            assert at in by_site and stack.direct_target(instruction) == by_site[at]['entry'] and debt == 16
            observed[at] = debt+8
            maximum = max(maximum, debt+8+analyzer.function(by_site[at]['entry'])['bytes'])
        elif operation == 'sub' and instruction.operands == 'rsp,0x8':
            assert at == symbols['invoke']
            debt += 8
        elif operation == 'add' and instruction.operands == 'rsp,0x8':
            debt -= 8
        elif operation == 'pushf':
            assert instruction.raw == b'\x9c'
            debt += 8
        elif operation == 'pop':
            assert instruction.raw == b'\x58' and instruction.operands == 'rax'
            debt -= 8
        elif operation == 'ret':
            assert debt == 8 and instruction.raw == b'\xc3'
            returns += 1
            continue
        elif operation in ('jmp', *stack.CONDITIONAL):
            target = stack.direct_target(instruction)
            if target != symbols['fail64']:
                todo.append((target, debt))
            if operation == 'jmp':
                continue
        else:
            assert operation not in ('push', 'popf', 'leave', 'iret', 'iretq')
            assert operation in stack.READ_ONLY or instruction.operands.split(',', 1)[0] not in stack.SP_NAMES
        assert debt >= 8
        maximum = max(maximum, debt)
        todo.append((instruction.following, debt))
    assert set(observed) == set(by_site) and set(observed.values()) == {ENTRY_DEBT} and returns == 1
    return dict(total_peak_bytes=maximum, assembly_entry_debt=ENTRY_DEBT,
        assembly_entry_debt_proved=True, all_nine_native_sites_proved=True,
        main_invoke_sites=invoke_sites, invoke_states=len(seen), normal_invoke_returns=returns,
        observer_maximum_stack_bytes=16, native_sites=[dict(site=at, debt=debt) for at, debt in sorted(observed.items())])


def review(graph_report_dict, link_report_path, fresh_output_path):
    """Bind supplied files and return a complete static proof; never run a guest."""
    output = Path(fresh_output_path).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema='heptakernel.ext2-dir-count-budget-guest-stack.v1', status='FAIL',
        output=str(output), compiler_invocations=0, native_entries=0, guest_executions=0,
        runtime_qualified=False, full_linux_acceptance='HOLD', source=identity(__file__))
    try:
        graph_bytes = json.dumps(graph_report_dict, sort_keys=True, indent=2).encode()+b'\n'
        graph = json.loads(graph_bytes)
        graph_path = output / 'graph-input.json'
        graph_path.write_bytes(graph_bytes)
        result['graph_snapshot'] = identity(graph_path)
        path = Path(link_report_path).resolve()
        result['link_report'] = identity(path)
        linked = json.loads(path.read_bytes())
        policy = stack.load_policy()
        assert policy['separate_stack_bytes']['syscall'] == STACK_BYTES
        result['unchanged_analyzer'] = identity(stack.__file__)
        result['policy'] = identity(stack.POLICY)
        decoder_name = shutil.which('objdump')
        assert decoder_name, 'GNU objdump is required for file-only decoding'
        decoder = Path(decoder_name).resolve()
        result['decoder'] = identity(decoder)
        objects, bindings, originals = _load_objects(graph, output)
        parsed, symbols, exports, spans, edges, rows, images = _bind_images(objects, linked, output)
        text = parsed['sections']['.text']
        start = symbols['long_entry']
        raw = image.section_bytes_at(parsed, start, text['address']+text['size']-start)
        decoded_path = output / 'decoded-long-mode-text.bin'
        decoded_path.write_bytes(raw)
        instructions = stack.decode(raw, start, decoder)
        analyzer = stack.Analyzer(instructions, spans, symbols, -1, STACK_BYTES-BOTTOM_GUARD-ENTRY_DEBT)
        roots = {name: analyzer.function(address) for name, address in exports.items()}
        assert all(row['return_sites'] > 0 for row in roots.values())
        peak = max(row['bytes'] for row in roots.values())
        for at in analyzer.decoded_reachable:
            instruction = instructions[at]
            assert instruction.operation in stack.READ_ONLY or instruction.operands.split(',', 1)[0] not in PROTECTED, \
                ('callee-preserved register write', hex(at), instruction.operation, instruction.operands)
        calls = [call for row in analyzer.functions.values() for call in row['calls']]
        by_call = {call['address']: call for call in calls}
        assert all(edge['site'] in by_call and by_call[edge['site']]['target'] == edge['target'] for edge in edges)
        names = {address: name for name, address in exports.items()}
        def label(address):
            if address in names:
                return names[address]
            row = next(row for row in rows if row['base'] <= address < row['base']+row['bytes'])
            return row['name']+'+0x%x' % (address-row['base'])
        for row in roots.values():
            row['chain_names'] = [label(address) for address in row['chain']]
        transport = _transport(instructions, symbols, linked['binding']['call_sites'], analyzer)
        assert transport['total_peak_bytes'] == peak+ENTRY_DEBT
        required = transport['total_peak_bytes']*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
        assert required <= STACK_BYTES-BOTTOM_GUARD
        for row in (*originals, *images, result['link_report'], result['unchanged_analyzer'],
                    result['policy'], result['decoder'], result['source']):
            assert identity(row['path']) == row, ('input changed during proof', row['path'])
        assert json.dumps(graph_report_dict, sort_keys=True, indent=2).encode()+b'\n' == graph_bytes
        result.update(status='PASS', objects=rows, images=images, metadata_bindings=bindings,
            complete_native_text=linked['binding']['complete_native_text'],
            native_text_snapshot=identity(output / 'bound-native-text.bin'), decoded_text_snapshot=identity(decoded_path),
            complete_allocated_sections_identical=True, all_original_relocations_and_loaded_text_bound=True,
            external_edges=edges, all_external_edges_reachable=True, ordinary_metadata_records=19, user_metadata_records=5,
            native_stack_peak=peak, required_bytes=required, allocation_bytes=STACK_BYTES, bottom_guard_bytes=BOTTOM_GUARD,
            minimum_capacity_multiple=policy['minimum_capacity_multiple'], additional_reserve_bytes=policy['additional_reserve_bytes'],
            roots=roots, function_analysis=list(analyzer.functions.values()),
            reachable_functions=len(analyzer.functions), reachable_instructions=len(analyzer.decoded_reachable),
            reachable_call_sites=len(calls), return_sites=sum(row['return_sites'] for row in analyzer.functions.values()),
            reachable_synchronous_traps=len(analyzer.trap_sites), balanced_returns_and_aligned_calls=True,
            callee_preserved_register_direct_writes=0, callee_preserved_registers_checked=['rbx', 'r12', 'r13', 'r14', 'r15'],
            saved_frame_pointer_and_return_address_spills_checked=True, **transport,
            limitations=['Synchronous software paths only; no CPL3, interrupts, nested entries or general exception recovery qualified.',
                'The original checker treats synchronous UD2 traps as terminal paths, with no recovery credit.',
                'This file-only proof executes neither native entries nor guests and does not establish functional outcomes.'])
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        _write(output / 'report.json', result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--graph-report', type=Path, required=True)
    parser.add_argument('--link-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    report = review(json.loads(arguments.graph_report.read_bytes()), arguments.link_report, arguments.output)
    print(json.dumps({key: report[key] for key in ('status', 'native_stack_peak',
        'assembly_entry_debt', 'total_peak_bytes', 'required_bytes', 'compiler_invocations',
        'native_entries', 'guest_executions')}, sort_keys=True))
