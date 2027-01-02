#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the actual directory dispatcher to its complete original providers.

The eleven-object shared image is an explicit host diagnostic. Its original
Kernel usercopy terminal remains present and byte-bound, but the host campaign
selects only paths that finish before that privileged terminal is invoked.
"""
from __future__ import annotations

import argparse
import ctypes as C
import json
from pathlib import Path
import shutil
import struct
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Directory dispatcher verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_whole_call_guest_support as original
import ext2_dir_whole_call_dispatch_v1_build_support as caller
import ext2_dir_fd_owner_guest_stack as stack

common = original.common
identity, sha, write_json = common.identity, common.sha, common.write_json
SCHEMA = 'heptakernel.ext2-dir-whole-dispatch-native-build.v1'
EXPORT = caller.author.EXPORTS[0]
ORDER = (*original.ORDINARY, 'terminal', 'dispatcher')
LINKER = b'''SECTIONS {
  __native_text_start = ADDR(.text);
  __native_text_end = ADDR(.text) + SIZEOF(.text);
} INSERT AFTER .text;
'''


def source_paths():
    return sorted(set(original.source_paths()) | set(caller.source_paths()) |
                  {Path(__file__).resolve(), Path(stack.__file__).resolve()})


def select(graph, subject):
    original.verify_graph(graph)
    caller.verify(subject)
    objects = {name: graph['objects'][name] for name in ORDER if name != 'dispatcher'}
    objects['dispatcher'] = dict(object=subject['native'], linked_object=subject['native'])
    ordinary = [r for name in original.ORDINARY
                for r in common.abi_records(objects[name]['object']['path'])]
    binding = original.userviews_contract.bind_ordinary_providers(subject['object_binding'], ordinary)
    assert len(objects) == 11 and len(ordinary) == 19
    return objects, binding


def bind_text(shared, objects):
    """Reconstruct every byte after the twelve declared call relocations."""
    final = common.elf(Path(shared).read_bytes())
    strict = original.elf(Path(shared).read_bytes())
    assert strict['kind'] == 3 and strict['bits'] == 64
    text = final['sections']['.text']
    assert all(not r['size'] for n, r in final['sections'].items() if n.startswith('.rel'))
    ranges, rows, all_exports, metadata, user_metadata = [], [], set(), [], []
    for name in ORDER:
        row = objects[name]
        assert identity(row['object']['path']) == row['object']
        assert identity(row['linked_object']['path']) == row['linked_object']
        raw = Path(row['linked_object']['path']).read_bytes()
        obj = common.elf(raw)
        entries = {n: r for n, r in obj['symbols'].items() if r['info'] == 18 and r['section']}
        assert entries and not all_exports.intersection(entries)
        all_exports.update(entries)
        bases = {final['symbols'][n]['value'] - r['value'] for n, r in entries.items()}
        assert len(bases) == 1
        base = bases.pop()
        expected = bytearray(obj['sections']['.text']['data'])
        assert expected
        edges = []
        for section in obj['sections'].values():
            if section['type'] not in (4, 9) or not section['size']:
                continue
            assert section['name'] == '.rela.text' and section['type'] == 4 and section['stride'] == 24
            for at in range(0, section['size'], 24):
                offset, info, addend = struct.unpack_from('<QQq', section['data'], at)
                target = obj['records'][info >> 32]['name']
                assert info & 0xffffffff == 4 and addend == -4
                assert 0 < offset <= len(expected) - 4 and expected[offset-1:offset+4] == b'\xe8\0\0\0\0'
                destination = final['symbols'][target]['value']
                displacement = destination - 4 - (base + offset)
                assert -(1 << 31) <= displacement < 1 << 31
                struct.pack_into('<i', expected, offset, displacement)
                edges.append(dict(offset=offset, target=target, displacement=displacement))
        assert len({r['offset'] for r in edges}) == len(edges)
        low, high = base - text['address'], base - text['address'] + len(expected)
        assert 0 <= low < high <= len(text['data']) and text['data'][low:high] == bytes(expected)
        assert all(high <= a or b <= low for a, b in ranges)
        ranges.append((low, high))
        for section, destination in (('.hia.abi', metadata), ('.hia.uabi', user_metadata)):
            if section in obj['sections']:
                destination.append(obj['sections'][section]['data'])
        rows.append(dict(name=name, original=row['object'], selected=row['linked_object'],
            exports=sorted(entries), base=base, text_bytes=len(expected),
            original_text_sha256=sha(obj['sections']['.text']['data']),
            linked_text_sha256=sha(expected), relocations=edges))
    assert {n for n, r in final['symbols'].items() if r['info'] == 18 and r['section']} == all_exports
    assert final['sections']['.hia.abi']['data'] == b''.join(metadata)
    assert final['sections']['.hia.uabi']['data'] == b''.join(user_metadata)
    assert sum(len(r['relocations']) for r in rows) == 12
    assert final['symbols']['__native_text_start']['value'] == text['address']
    assert final['symbols']['__native_text_end']['value'] == text['address'] + len(text['data'])
    return dict(complete_object_text_bound=True, objects=rows,
        shared=identity(shared), text_bytes=len(text['data']), text_sha256=sha(text['data']),
        ordinary_metadata_records=19, user_metadata_records=6, external_rel32_sites=12,
        immutable_inputs_preserved=True, no_dynamic_relocations=True,
        mixed_profile_gate_claimed=False)


def build(graph_path, subject_path, core, output):
    graph_path, subject_path, core, output = map(lambda p: Path(p).resolve(),
        (graph_path, subject_path, core, output))
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        graph_report=identity(graph_path), dispatcher_report=identity(subject_path),
        host_diagnostic=True, default_runtime_integrated=False,
        actual_privileged_calls=0, guest_executions=0, full_linux_acceptance='HOLD')
    try:
        graph, subject = json.loads(graph_path.read_bytes()), json.loads(subject_path.read_bytes())
        objects, report['provider_binding'] = select(graph, subject)
        report['sources'] = {}
        for path in source_paths():
            rel = path.relative_to(ROOT).as_posix()
            report['sources'][rel] = identity(path)
            dest = output / 'inputs' / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(path.read_bytes())
        library, gate, report['gate'] = common.make_gate(core, output / 'gate')
        report['admission'] = original.admit_ordinary(output / 'ordinary-admission', graph, gate)
        paths = [Path(objects[n]['linked_object']['path']) for n in ORDER]
        linker, shared = output / 'native.ld', output / 'directory-dispatch.so'
        linker.write_bytes(LINKER)
        report['host_tools'] = {name: identity(Path(shutil.which(name)).resolve()) for name in ('ld', 'nm', 'objdump')}
        with common.sealed_objects(paths, [sha(p.read_bytes()) for p in paths]) as sealed:
            common.run_logged(output, 'link', [report['host_tools']['ld']['path'], '-shared',
                '--no-undefined', '-Bsymbolic', '-z', 'noexecstack', '-T', linker, '-o', shared,
                *sealed['paths']], pass_fds=sealed['descriptors'])
            common.verify_originals(paths, sealed['payloads'])
        assert not common.run_logged(output, 'undefined', [report['host_tools']['nm']['path'], '-u', shared]).strip()
        report['binding'] = bind_text(shared, objects)
        common.run_logged(output, 'objdump', [report['host_tools']['objdump']['path'], '-d', '-w', '-z',
            '-M', 'intel', '--insn-width=16', shared])
        report['stack'] = stack.prove(shared, output / 'objdump.stdout', [EXPORT],
            capacity=262144, caller_debt=248, guard_bytes=64, reserve=4096,
            capacity_multiple=3, allow_shared_object=True)
        report['stack']['production_transport_qualified'] = False
        report['stack']['entry_debt_scope'] = 'Inherited 248-byte CPL3 allowance only; this shared image proves the native chain, not a new Capture/callback transport.'
        report.update(status='LINKED', shared=identity(shared), linker=identity(linker),
            disassembly=identity(output / 'objdump.stdout'), selected_native_objects=11,
            actual_gate_compilations=1, actual_gate_calls=1, actual_dispatcher_calls=0)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def verify(report):
    assert report['schema'] == SCHEMA and report['status'] == 'LINKED'
    assert report['host_diagnostic'] is True and report['default_runtime_integrated'] is False
    assert report['actual_privileged_calls'] == report['guest_executions'] == report['actual_dispatcher_calls'] == 0
    assert report['full_linux_acceptance'] == 'HOLD'
    for key in ('graph_report', 'dispatcher_report', 'shared', 'linker', 'disassembly'):
        assert identity(report[key]['path']) == report[key]
    assert Path(report['linker']['path']).read_bytes() == LINKER
    graph = json.loads(Path(report['graph_report']['path']).read_bytes())
    subject = json.loads(Path(report['dispatcher_report']['path']).read_bytes())
    objects, provider = select(graph, subject)
    assert provider == report['provider_binding'] and bind_text(report['shared']['path'], objects) == report['binding']
    current = {p.relative_to(ROOT).as_posix(): identity(p) for p in source_paths()}
    assert current == report['sources']
    for rel, row in current.items():
        assert (Path(report['output']) / 'inputs' / rel).read_bytes() == Path(row['path']).read_bytes()
    proof = stack.prove(report['shared']['path'], report['disassembly']['path'], [EXPORT],
        capacity=262144, caller_debt=248, guard_bytes=64, reserve=4096,
        capacity_multiple=3, allow_shared_object=True)
    expected = dict(report['stack'])
    assert expected.pop('production_transport_qualified') is False
    assert expected.pop('entry_debt_scope') == 'Inherited 248-byte CPL3 allowance only; this shared image proves the native chain, not a new Capture/callback transport.'
    assert proof == expected and report['selected_native_objects'] == 11
    return report


def load(report):
    verify(report)
    shared = Path(report['shared']['path'])
    parsed = common.elf(shared.read_bytes())
    library = C.CDLL(str(shared))
    functions, bases = {}, set()
    for name in (EXPORT, *original.fd_guest.ENTRIES):
        function = getattr(library, name)
        function.argtypes, function.restype = [C.c_void_p, C.c_uint64] * 3, C.c_uint64
        functions[name] = function
        bases.add(C.cast(function, C.c_void_p).value - parsed['symbols'][name]['value'])
    assert len(bases) == 1
    base = bases.pop()
    text = parsed['sections']['.text']
    def check():
        assert C.string_at(base + text['address'], len(text['data'])) == text['data']
    check()
    return library, functions, check


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--graph-report', type=Path)
    parser.add_argument('--dispatcher-report', type=Path)
    parser.add_argument('--core-compiler', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-report', type=Path)
    args = parser.parse_args()
    if args.verify_report:
        if any((args.graph_report, args.dispatcher_report, args.core_compiler, args.output)):
            parser.error('saved verification accepts only --verify-report')
        report = verify(json.loads(args.verify_report.read_bytes()))
        print(json.dumps(dict(status='PASS', new_native_calls=0, new_guest_executions=0,
            shared=report['shared']), sort_keys=True))
    else:
        if not all((args.graph_report, args.dispatcher_report, args.core_compiler, args.output)):
            parser.error('build requires both reports, the original Core compiler and a fresh output')
        report = build(args.graph_report, args.dispatcher_report, args.core_compiler, args.output)
        print(json.dumps(dict(status=report['status'], shared=report['shared'],
            native_stack_bytes=report['stack']['native_chain_bytes'],
            required_stack_bytes=report['stack']['required_with_margin']), sort_keys=True))
