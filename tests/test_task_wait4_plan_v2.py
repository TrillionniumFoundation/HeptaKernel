#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile, admit and execute the normal-child wait4 options adapter."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import json
import mmap
from pathlib import Path
import shutil
import struct
import sys

SOURCE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE_ROOT / 'tests'))

from task_wait4_plan_v2_cases import (MASK, READY, SHAPES, cases, changed, ledger,
                                     predict, raw_request, word)
import task_wait4_plan_v2_linux as linux

EXPORT = 'native_task_wait4_plan_v2'
PROVIDER = 'native_task_wait_plan'
SOURCE = SOURCE_ROOT / 'src/task_wait4_plan_v2.hepta'
ABI = SOURCE_ROOT / 'compatibility/task-wait4-plan-v2-abi.json'
PROVIDER_OBJECT_SHA256 = 'dbbb8256df53978a8441a05b6fbc0699e6124ec41ec6467de9023ae6961c6ffb'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=digest(raw))


def inspect_caller(owner, row):
    raw = Path(row['path']).read_bytes()
    assert digest(raw) == row['object_sha256']
    parsed = owner.elf(raw)
    section = parsed['sections']['.text']
    assert (section['size'], digest(section['data'])) == (row['text_bytes'], row['text_sha256'])
    exports = {name: value for name, value in parsed['symbols'].items()
               if value['info'] == 18 and value['section'] == section['index']}
    assert set(exports) == {EXPORT}
    undefined = {name: value for name, value in parsed['symbols'].items() if name and value['section'] == 0}
    assert set(undefined) == {PROVIDER}
    records = owner.abi_records(Path(row['path']))
    assert records == row['abi']
    assert [[r['name'], r['kind'], r['parameters'], r['result'], r['effects'],
             r['register_words'], r['calls'], r['contract']] for r in records] == [
        [EXPORT, 2, [6, 6, 7], 1, 14, 6, 0, 1],
        [PROVIDER, 1, [6, 6, 7], 1, 14, 6, 1, 1]]
    metadata = parsed['sections']['.hia.abi']
    assert (metadata['type'], metadata['flags'], metadata['alignment'], metadata['size']) == (1, 0, 8, 672)
    relocations = parsed['sections']['.rela.text']
    assert relocations['size'] == 24
    offset, info, addend = struct.unpack('<QQq', relocations['data'])
    assert info & 0xFFFFFFFF == 4 and addend == -4 and 1 <= offset and offset + 4 <= section['size']
    assert section['data'][offset - 1] == 0xE8 and section['data'][offset:offset + 4] == bytes(4)
    assert parsed['records'][info >> 32]['name'] == PROVIDER
    assert all(not item['size'] or name == '.rela.text'
               for name, item in parsed['sections'].items() if item['type'] in (4, 9))
    return parsed, exports


def bind_complete_graph(owner, rows, library):
    """Check both complete object texts, their sole relocation and all metadata."""
    final = owner.elf(Path(library).read_bytes())
    complete_text = final['sections']['.text']
    metadata = []
    intervals = []
    results = []
    for row in rows:
        parsed = owner.elf(Path(row['path']).read_bytes())
        section = parsed['sections']['.text']
        exports = {name: value for name, value in parsed['symbols'].items()
                   if value['info'] == 18 and value['section'] == section['index']}
        bases = {final['symbols'][name]['value'] - value['value'] for name, value in exports.items()}
        assert len(bases) == 1
        base = bases.pop()
        expected = bytearray(section['data'])
        relocations = parsed['sections'].get('.rela.text', dict(size=0, data=b''))
        for at in range(0, relocations['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', relocations['data'], at)
            target = parsed['records'][info >> 32]['name']
            assert target == PROVIDER and info & 0xFFFFFFFF == 4 and addend == -4
            assert expected[offset - 1] == 0xE8 and expected[offset:offset + 4] == bytes(4)
            displacement = final['symbols'][target]['value'] + addend - base - offset
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into('<i', expected, offset, displacement)
        start = base - complete_text['address']
        assert 0 <= start and start + len(expected) <= len(complete_text['data'])
        assert complete_text['data'][start:start + len(expected)] == bytes(expected)
        intervals.append((base, base + len(expected)))
        metadata.append(parsed['sections']['.hia.abi']['data'])
        results.append(dict(object=identity(row['path']), linked_text_bytes=len(expected),
                            linked_text_sha256=digest(expected), exports=sorted(exports),
                            external_relocations=relocations['size'] // 24))
    intervals.sort()
    assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
    assert final['sections']['.hia.abi']['data'] == b''.join(metadata)
    return dict(objects=results, complete_metadata_sha256=digest(b''.join(metadata)),
                complete_metadata_bytes=len(b''.join(metadata)))


def stack_bound(owner, library):
    parsed = owner.elf(Path(library).read_bytes())
    section = parsed['sections']['.text']
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    decoder = Path(shutil.which('objdump')).resolve()
    policy = owner.stack.load_policy()
    assert (policy['minimum_capacity_multiple'], policy['additional_reserve_bytes']) == (3, 4096)
    instructions = owner.stack.decode(section['data'], section['address'], decoder)
    bounds = {}
    for name in (EXPORT,) + owner.EXPORTS:
        analyzer = owner.stack.Analyzer(instructions,
            [(section['address'], section['address'] + section['size'])], symbols, -1, 65536)
        result = analyzer.function(symbols[name])
        assert result['return_sites'] > 0 and not analyzer.handoff_sites
        required = 3 * (result['bytes'] + 8) + 4096
        assert required <= 65536, (name, required)
        bounds[name] = dict(decoded_bytes=result['bytes'], required_bytes=required,
                           reachable_functions=len(analyzer.functions), critical_chain=result['chain'])
    return dict(exports=bounds, capacity=65536, minimum_capacity_multiple=3, reserve_bytes=4096,
                maximum_required_bytes=max(row['required_bytes'] for row in bounds.values()),
                policy=identity(owner.stack.POLICY), checker=identity(owner.stack.__file__),
                decoder=identity(decoder))


def loaded_text(owner, library, path):
    parsed = owner.elf(Path(path).read_bytes())
    address = C.cast(getattr(library, EXPORT), C.c_void_p).value
    slide = address - parsed['symbols'][EXPORT]['value']
    section = parsed['sections']['.text']
    actual = C.string_at(slide + section['address'], section['size'])
    assert actual == section['data']
    return dict(bytes=len(actual), sha256=digest(actual))


def call_row(function, row, guarded, *, allow_difference=False):
    before, lengths = row['before'], row['lengths']
    status, after = predict(before, lengths)
    views = []
    try:
        arguments = []
        for index, (raw, length) in enumerate(zip(before, lengths, strict=True)):
            tail = bytes([0x6D + index]) * 19
            view = guarded(raw + tail, readonly=index < 2, guard_end=True)
            views.append(view)
            arguments.extend((view.address, length))
        actual = int(function(*arguments))
        observed = tuple(C.string_at(view.address, len(raw)) for view, raw in zip(views, before, strict=True))
        different = actual != status or observed != after
        if allow_difference:
            assert different, row['name']
            # Incorrect variants may change logical results, never allocation tails.
            for index, (view, raw) in enumerate(zip(views, observed, strict=True)):
                view.check(raw + bytes([0x6D + index]) * 19)
        else:
            assert not different, (row['name'], status, actual)
            for index, (view, raw) in enumerate(zip(views, after, strict=True)):
                view.check(raw + bytes([0x6D + index]) * 19)
        return dict(name=row['name'], lengths=list(lengths), before=[raw.hex() for raw in before],
                    after=[raw.hex() for raw in observed], status=actual,
                    expected_status=status, incorrect_variant_detected=allow_difference,
                    all_mapping_canaries_unchanged=True, readonly_inputs=True)
    finally:
        for view in views:
            view.close()


def protected_shape_calls(function):
    system = C.CDLL(None, use_errno=True)
    system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    system.mprotect.restype = C.c_int
    mapping = mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    address = C.addressof(C.c_ubyte.from_buffer(mapping))
    assert system.mprotect(address, mmap.PAGESIZE, 0) == 0
    rows = []
    try:
        for root, size in enumerate(SHAPES):
            for length in (0, size - 1, size + 1, 1 << 63, MASK):
                lengths = list(SHAPES)
                lengths[root] = length
                actual = int(function(address, lengths[0], address, lengths[1], address, lengths[2]))
                assert actual == (-22) & MASK
                rows.append(dict(lengths=lengths, status=actual, all_payloads_inaccessible=True))
    finally:
        assert system.mprotect(address, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        mapping.close()
    return rows


def controls(source):
    """Recompiled semantic variants, each exercised through original admission."""
    specs = [
        ('omitted-clone-filter',
         'excludes_normal:bool = bool.and(only_clone,not_all)',
         'excludes_normal:bool = const() {"value":false}', 2, -1, 0x80000000),
        ('wall-does-not-override-clone',
         'excludes_normal:bool = bool.and(only_clone,not_all)',
         'excludes_normal:bool = bool.or(only_clone,only_clone)', 2, -1, 0xC0000000),
        ('lost-nohang',
         'canonical_options:u64 = bit.and(options32,nohang_mask)',
         'canonical_options:u64 = const() {"value":0}', 1, -1, 1),
        ('raw-pid-not-truncated',
         'pid_low_mask:u64 = const() {"value":4294967295}',
         'pid_low_mask:u64 = const() {"value":18446744073709551615}', 2, 0x10000001D, 0),
    ]
    for name, old, new, state, pid, options in specs:
        assert old.encode() in source
        variant = source.replace(old.encode(), new.encode())
        current = ledger(state)
        yield name, variant, dict(name=name,
            before=(raw_request(current, pid=pid, options=options), current, bytes([0xA5]) * 352), lengths=SHAPES)


def run(args):
    if not __debug__ or sys.flags.optimize:
        raise RuntimeError('Native qualification requires Python assertions')
    repository = args.repository.resolve()
    sys.path[:0] = [str(repository / 'tests'), str(repository / 'tools')]
    import task_terminal_wait_build_support as owner
    from hia_link_views_support import GuardedView
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    source = SOURCE.read_bytes()
    contract = json.loads(ABI.read_bytes())
    assert contract['source_sha256'] == digest(source)
    assert contract['exports'][0]['name'] == EXPORT
    original = owner.source_binding()
    assert contract['provider']['source_sha256'] == original['source']['sha256']
    assert contract['provider']['object_sha256'] == PROVIDER_OBJECT_SHA256
    core = args.core_compiler.resolve()
    compiler_dir = args.disjoint_compiler_dir.resolve()
    assert digest(core.read_bytes()) == json.loads((repository / 'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    qualification = owner.disjoint.validate_compiler(compiler_dir)
    compiler = compiler_dir / 'compiler-rebuilt-2'
    objects = output / 'objects'
    caller = owner.compile_source(objects, compiler, source, name='wait4-plan-v2')
    inspect_caller(owner, caller)
    provider = owner.compile_source(objects, compiler, owner.SOURCE.read_bytes(), name='terminal-wait-provider')
    owner.inspect_object(provider)
    assert provider['object_sha256'] == PROVIDER_OBJECT_SHA256

    def link(caller_row, directory):
        directory.mkdir()
        rows = [caller_row, provider]
        graph = owner.unified.admit_and_link(core, directory,
            [Path(row['path']) for row in rows], exported=EXPORT,
            expected_object_sha256=[row['object_sha256'] for row in rows])
        gate = graph['prelink']
        assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (2, 6, 1, 24, 0)
        path = Path(graph['linked']['path'])
        binding = bind_complete_graph(owner, rows, path)
        stack = stack_bound(owner, path)
        library = C.CDLL(str(path))
        function = getattr(library, EXPORT)
        function.argtypes = [C.c_void_p, C.c_uint64] * 3
        function.restype = C.c_uint64
        text = loaded_text(owner, library, path)
        return graph, binding, stack, library, function, text

    graph, binding, stack, library, function, before_text = link(caller, output / 'admission')
    observations = output / 'native-observations.jsonl.gz'
    ordinary_calls = 0
    linux_calls = 0
    with gzip.open(observations, 'wt') as stream:
        for row in cases():
            observation = call_row(function, row, GuardedView)
            stream.write(json.dumps(observation, sort_keys=True) + '\n')
            ordinary_calls += 1
        linux_report = json.loads(args.linux_report.read_text()) if args.linux_report else linux.run(output / 'linux')
        assert linux_report['schema'] == 'heptakernel.task-wait4-options-linux.v2' and linux_report['status'] == 'PASS'
        for index, record in enumerate(linux_report['rows']):
            before = (bytes.fromhex(record['raw_hex']), bytes.fromhex(record['ledger_hex']), bytes([0xA5]) * 352)
            row = dict(name=f'linux/{index}', before=before, lengths=SHAPES)
            observed = call_row(function, row, GuardedView)
            assert observed['after'][2] == record['planned_workspace_hex']
            plan = bytes.fromhex(observed['after'][2])[64:]
            assert word(plan, 48) == record['result'] & MASK
            assert (word(plan, 56) if word(plan, 272) else record['status_before']) == record['status_after']
            stream.write(json.dumps(observed, sort_keys=True) + '\n')
            linux_calls += 1
    protected = protected_shape_calls(function)
    after_text = loaded_text(owner, library, graph['linked']['path'])
    assert before_text == after_text
    incorrect = []
    for name, variant, row in controls(source):
        directory = output / ('control-' + name)
        directory.mkdir()
        compiled = owner.compile_source(directory / 'objects', compiler, variant, name=name)
        inspect_caller(owner, compiled)
        control_graph, control_binding, control_stack, control_library, control_function, control_text = link(compiled, directory / 'admission')
        observation = call_row(control_function, row, GuardedView, allow_difference=True)
        assert loaded_text(owner, control_library, control_graph['linked']['path']) == control_text
        incorrect.append(dict(name=name, caller=compiled, graph=control_graph,
            binding=control_binding, stack=control_stack, observation=observation))
    paths = sorted(set(owner.source_paths()) | set(owner.disjoint.input_paths()))
    source_inputs = {}
    for path in paths:
        relative = str(path.relative_to(repository))
        destination = output / 'inputs' / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(path.read_bytes())
        source_inputs[relative] = identity(path)
    for relative in ('src/task_wait4_plan_v2.hepta', 'compatibility/task-wait4-plan-v2-abi.json',
                     'tests/task_wait4_plan_v2_cases.py', 'tests/task_wait4_plan_v2_linux.py',
                     'tests/test_task_wait4_plan_v2.py', 'docs/native-task-wait4-options-v2.md'):
        path = SOURCE_ROOT / relative
        destination = output / 'inputs' / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(path.read_bytes())
        source_inputs[relative] = identity(path)
    (output / 'linux-report.json').write_text(json.dumps(linux_report, indent=2, sort_keys=True) + '\n')
    report = dict(schema='heptakernel.task-wait4-plan-native.v2', status='PASS',
        source=identity(SOURCE), abi=identity(ABI), source_inputs=source_inputs,
        core=identity(core), disjoint=identity(compiler), compiler_qualification=qualification,
        caller=caller, provider=provider, graph=graph, complete_binding=binding, stack=stack,
        loaded_text_before=before_text, loaded_text_after=after_text,
        ordinary_native_calls=ordinary_calls, Linux_comparison_native_calls=linux_calls,
        protected_shape_native_calls=len(protected), protected_shapes=protected,
        production_native_calls=ordinary_calls + linux_calls + len(protected),
        incorrect_variant_native_calls=len(incorrect), incorrect_variants=incorrect,
        native_observations=identity(observations), Linux_report=identity(output / 'linux-report.json'),
        actual_Linux_wait4_calls=linux_report['actual_wait4_subject_calls'],
        default_runtime_changed=False, privileged_calls=0, guest_executions=0,
        whole_Linux_acceptance='HOLD')
    (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', type=Path, default=SOURCE_ROOT)
    parser.add_argument('--core-compiler', type=Path, required=True)
    parser.add_argument('--disjoint-compiler-dir', type=Path, required=True)
    parser.add_argument('--linux-report', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = run(args)
    print(json.dumps({key: result[key] for key in ('status', 'production_native_calls',
        'ordinary_native_calls', 'Linux_comparison_native_calls', 'protected_shape_native_calls',
        'incorrect_variant_native_calls', 'actual_Linux_wait4_calls')}, sort_keys=True))


if __name__ == '__main__':
    main()
