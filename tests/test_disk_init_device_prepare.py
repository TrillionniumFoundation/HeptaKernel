#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify bounded device-context preparation without device I/O or guest credit."""
from __future__ import annotations

import argparse
import ast
import ctypes as C
import gzip
import hashlib
import json
import mmap
import os
from pathlib import Path
import secrets
import shutil
import signal
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Device-preparation tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_device_prepare_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
SIZES = (512, 256)
PHASE, COUNT, MARKER = 16, 48, 144
PRESERVED = ((0, 16), (24, 24), (56, 88), (152, 360))
COUNTS = (0, 1, 7, (1 << 32) + 3, 1 << 63, MASK - 1, MASK)
PHASES = (0, 3, 11, MASK)
CONTEXTS = ('zero', 'ff', 'ramp', 'random')
sha, identity, elf = native.sha, native.identity, native.elf


def word(raw, at):
    return struct.unpack_from('<Q', raw, at)[0]


def put(raw, at, value):
    struct.pack_into('<Q', raw, at, value & MASK)


class Root:
    def __init__(self, raw):
        self.owner = C.create_string_buffer(self.guarded(raw), len(raw) + 64)
        self.pointer = C.addressof(self.owner) + 32

    @staticmethod
    def guarded(raw):
        return b'\x69' * 32 + bytes(raw) + b'\xb7' * 32

    def read(self):
        raw = self.owner.raw
        assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
        return raw[32:-32]


def prediction(before, lengths):
    """Independent whole-root contract; no production helper or byte loop."""
    assert tuple(map(len, before)) == SIZES
    if tuple(lengths) != SIZES:
        return MASK - 21, list(map(bytes, before))
    runtime = bytearray(before[0])
    count = word(runtime, COUNT)
    put(runtime, MARKER, 1)
    put(runtime, PHASE, 3)
    put(runtime, COUNT, count + 1)
    return 0, [bytes(runtime), bytes(256)]


def seeded_roots(seed, label, *, count, phase, context):
    runtime = bytearray(hashlib.shake_256(seed + label.encode()).digest(512))
    put(runtime, COUNT, count)
    put(runtime, PHASE, phase)
    put(runtime, MARKER, 0xfedcba9876543210)
    runtime[511] = 0x9d
    contexts = dict(zero=bytes(256), ff=b'\xff' * 256, ramp=bytes(range(256)),
                    random=hashlib.shake_256(seed + label.encode() + b'context').digest(256))
    assert context in contexts
    return [bytes(runtime), contexts[context]]


def shape_cases():
    rows = []
    for index, size in enumerate(SIZES):
        for bad in (0, size - 1, size + 1, MASK):
            lengths = list(SIZES); lengths[index] = bad
            rows.append(tuple(lengths))
    rows.extend(((0, 0), (513, 257), (MASK, MASK)))
    assert len(set(rows)) == len(rows) == 11
    return rows


def planned_cases(seed):
    rows = []
    for count in COUNTS:
        for phase in PHASES:
            for context in CONTEXTS:
                name = f'matrix-{count}-{phase}-{context}'
                before = seeded_roots(seed, name, count=count, phase=phase, context=context)
                rows.append(dict(name=name, before=before, lengths=SIZES, replay_of=None))
                if count in (MASK - 1, MASK):
                    after = prediction(before, SIZES)[1]
                    rows.append(dict(name='replay-' + name, before=after,
                                     lengths=SIZES, replay_of=name))
    for lengths in shape_cases():
        name = 'shape-' + '-'.join(map(str, lengths))
        before = seeded_roots(seed, name, count=MASK, phase=MASK, context='ff')
        rows.append(dict(name=name, before=before, lengths=lengths, replay_of=None))
    assert len(rows) == len({row['name'] for row in rows}) == 155
    assert sum(row['replay_of'] is not None for row in rows) == 32
    return rows


def controls():
    return [
        ('accept-wrong-runtime-size', 'runtime_wanted:usize = const() {"value":512}',
         'runtime_wanted:usize = const() {"value":513}', (513, 256)),
        ('accept-wrong-context-size', 'context_wanted:usize = const() {"value":256}',
         'context_wanted:usize = const() {"value":257}', (512, 257)),
        ('skip-first-context-byte', 'first:usize = const() {"value":0}',
         'first:usize = const() {"value":1}', SIZES),
        ('skip-last-context-byte', 'clear_end:usize = const() {"value":256}',
         'clear_end:usize = const() {"value":255}', SIZES),
        ('fill-context-nonzero', 'zero:u8 = const() {"value":0}',
         'zero:u8 = const() {"value":1}', SIZES),
        ('clear-runtime-instead-of-context', 'buffer.store(byte_context,byte_at,zero)',
         'buffer.store(byte_runtime,byte_at,zero)', SIZES),
        ('omit-initialized-marker',
         'marked:u32 = call(publish_runtime,initialized_at,initialized) {"function":"device_prepare_write_word"}',
         'marked:u32 = const() {"value":0}', SIZES),
        ('wrong-initialized-marker', 'initialized:u64 = const() {"value":1}',
         'initialized:u64 = const() {"value":2}', SIZES),
        ('wrong-marker-offset', 'initialized_at:usize = const() {"value":144}',
         'initialized_at:usize = const() {"value":152}', SIZES),
        ('omit-phase-publication',
         'phased:u32 = call(publish_runtime,phase_at,phase) {"function":"device_prepare_write_word"}',
         'phased:u32 = const() {"value":0}', SIZES),
        ('wrong-phase', 'phase:u64 = const() {"value":3}',
         'phase:u64 = const() {"value":11}', SIZES),
        ('wrong-phase-offset', 'phase_at:usize = const() {"value":16}',
         'phase_at:usize = const() {"value":24}', SIZES),
        ('omit-count-publication',
         'counted:u32 = call(publish_runtime,count_at,next) {"function":"device_prepare_write_word"}',
         'counted:u32 = const() {"value":0}', SIZES),
        ('reset-count', 'next:u64 = int.add.wrap(count,one)',
         'next:u64 = const() {"value":1}', SIZES),
        ('wrong-count-increment', 'one:u64 = const() {"value":1}',
         'one:u64 = const() {"value":2}', SIZES),
        ('wrong-count-offset', 'count_at:usize = const() {"value":48}',
         'count_at:usize = const() {"value":56}', SIZES),
        ('truncate-count-to-u32', 'next:u64 = int.add.wrap(count,one)',
         'low_count:u32 = int.cast(count) {"mode":"wrap"}\n' +
         '  low_one:u32 = const() {"value":1}\n' +
         '  low_next:u32 = int.add.wrap(low_count,low_one)\n' +
         '  next:u64 = int.cast(low_next) {"mode":"wrap"}', SIZES),
        ('wrong-success-status', 'success:u64 = const() {"value":0}',
         'success:u64 = const() {"value":1}', SIZES),
        ('wrong-shape-status', 'shape_error:u64 = const() {"value":18446744073709551594}',
         'shape_error:u64 = const() {"value":0}', (511, 256)),
        ('write-preserved-runtime-tail',
         '  initialized_at:usize = const() {"value":144}',
         '  unowned_at:usize = const() {"value":511}\n' +
         '  unowned_zero:u8 = const() {"value":0}\n' +
         '  _ = buffer.store(publish_runtime,unowned_at,unowned_zero)\n' +
         '  initialized_at:usize = const() {"value":144}', SIZES),
        ('omit-entire-context-clear',
         'first:usize = const() {"value":0}',
         'first:usize = const() {"value":256}', SIZES),
    ]


def inventory(seed):
    return dict(schema='heptakernel.disk-init-device-prepare-cases.v1',
        guarded=[dict(name=row['name'], lengths=list(row['lengths']),
                      replay_of=row['replay_of'],
                      before_sha256=[sha(raw) for raw in row['before']])
                 for row in planned_cases(seed)],
        protected_bad_shapes=[list(row) for row in shape_cases()],
        compiled_controls=[dict(name=name, lengths=list(lengths))
                           for name, _, _, lengths in controls()])


def control_case(seed, name, lengths):
    return dict(name=name, lengths=lengths, replay_of=None,
                before=seeded_roots(seed, 'control-' + name,
                    count=(1 << 32) + 3, phase=MASK, context='ff'))


def load_function(path):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 2
    function.restype = C.c_uint64
    parsed = elf(path.read_bytes()); section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def source_paths():
    """Static local import closure, independent of ambient imported modules."""
    paths = {Path(__file__).resolve(), *native.source_paths()}
    pending, seen = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(node.module + '.' + alias.name for alias in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    return sorted(paths | seen)


def verify_saved(path):
    """Replay the exact case inventory and all guarded roots without native calls."""
    path = Path(path); seed = path.with_name('seed.bin').read_bytes()
    assert len(seed) == 32
    assert json.loads(path.with_name('case-inventory.json').read_bytes()) == inventory(seed)
    planned = {row['name']: row for row in planned_cases(seed)}
    variants = {name: control_case(seed, name, lengths) for name, _, _, lengths in controls()}
    assert not (set(planned) & set(variants)) and len(variants) == 21
    seen, outputs = set(), {}
    ordinary = rejected = replayed = altered = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            name = row['name']; assert name not in seen; seen.add(name)
            case = variants[name] if row['compiled_control'] else planned[name]
            assert tuple(row['lengths']) == tuple(case['lengths'])
            assert row['replay_of'] == case['replay_of']
            before_guarded = [bytes.fromhex(v) for v in row['before_guarded_hex']]
            after_guarded = [bytes.fromhex(v) for v in row['after_guarded_hex']]
            assert len(before_guarded) == len(after_guarded) == 2
            for raw, size in zip(before_guarded + after_guarded, SIZES * 2, strict=True):
                assert len(raw) == size + 64
                assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
            before = [raw[32:-32] for raw in before_guarded]
            assert before == case['before']
            if case['replay_of'] is not None:
                assert outputs[case['replay_of']] == before
                replayed += 1
            wanted, expected = prediction(before, row['lengths'])
            assert row['expected_result'] == wanted
            ranges = row['allocation_ranges']
            assert len(ranges) == 2 and ranges == sorted(ranges)
            assert ranges[0][1] <= ranges[1][0]
            assert sorted((address - 32, address + size + 32)
                          for address, size in zip(row['addresses'], SIZES, strict=True)) == [
                              tuple(interval) for interval in ranges]
            equal = row['actual'] == wanted and after_guarded == [Root.guarded(v) for v in expected]
            assert equal is not row['compiled_control']
            if row['compiled_control']:
                altered += 1
            else:
                ordinary += 1
                rejected += tuple(row['lengths']) != SIZES
                outputs[name] = [raw[32:-32] for raw in after_guarded]
    assert seen == set(planned) | set(variants)
    return dict(guarded_original_calls=ordinary, guarded_shape_refusals=rejected,
                boundary_replays=replayed, compiled_control_calls=altered,
                exact_seeded_inventory_replayed=True, complete_guarded_roots_replayed=True,
                native_calls_added=0)


def protected_shapes(function, output):
    """A real inaccessible page proves shape refusal precedes payload access."""
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader)
        signal.alarm(30)
        rows = []
        try:
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            mapping = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            pointer = C.addressof(C.c_char.from_buffer(mapping))
            assert libc.mprotect(pointer, 4096, 0) == 0
            for lengths in shape_cases():
                with (output / 'protected-attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(lengths=lengths, stage='before_call')) + '\n')
                result = int(function(pointer, lengths[0], pointer, lengths[1]))
                assert result == MASK - 21
                row = dict(lengths=list(lengths), result=result)
                rows.append(row)
                with (output / 'protected-attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(row, stage='returned')) + '\n')
            assert libc.mprotect(pointer, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            mapping.close()
            payload = dict(status='PASS', native_calls=len(rows), cases=rows,
                           all_payload_pointers_inaccessible=True,
                           aliased_valid_roots_qualified=False)
            os.write(writer, json.dumps(payload, sort_keys=True).encode())
            os._exit(0)
        except BaseException as error:
            os.write(writer, json.dumps(dict(status='FAIL', error=repr(error),
                                             native_calls=len(rows), cases=rows)).encode())
            os._exit(1)
    os.close(writer)
    raw = os.read(reader, 65536); os.close(reader)
    _, status = os.waitpid(child, 0)
    (output / 'protected-child.stdout').write_bytes(raw)
    assert os.waitstatus_to_exitcode(status) == 0, (status, raw)
    result = json.loads(raw)
    assert result['status'] == 'PASS' and result['native_calls'] == 11
    assert [tuple(row['lengths']) for row in result['cases']] == shape_cases()
    assert all(row['result'] == MASK - 21 for row in result['cases'])
    native.write_json(output / 'protected-shapes.json', result)
    assert json.loads((output / 'protected-shapes.json').read_bytes()) == result
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-device-prepare-host.v1', status='FAIL',
        output=str(output), runtime_qualified=False, guest_executions=0,
        full_linux_acceptance='HOLD', device_io_performed=False,
        privileged_operations=False, provider_calls=0, physical_ownership_qualified=False,
        intermediate_publication_timing_observed=False, attempted_guarded_calls=0,
        attempted_control_calls=0, compiled_control_calls=0, cases=[])
    trace = None
    try:
        built = native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report'] = identity(args.native_report)
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes(); assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        report['source_inputs'] = inputs
        tools = {}
        for name in ('ld', 'nm'):
            path = shutil.which(name); assert path is not None, name
            tools[name] = identity(Path(path).resolve())
        tools['python'] = identity(Path(sys.executable).resolve())
        report['tools'] = tools
        commands = []; report['commands'] = commands
        def command(argv, *, pass_fds=()):
            argv = list(map(str, argv))
            run = subprocess.run(argv, capture_output=True, timeout=60, pass_fds=pass_fds)
            index = len(commands)
            stdout, stderr = output / f'command-{index}.stdout', output / f'command-{index}.stderr'
            stdout.write_bytes(run.stdout); stderr.write_bytes(run.stderr)
            commands.append(dict(argv=argv, returncode=run.returncode,
                                 stdout=identity(stdout), stderr=identity(stderr)))
            assert run.returncode == 0 and not run.stderr, commands[-1]
            return run.stdout
        def link_control(caller, destination):
            paths, hashes = [Path(caller['path'])], [caller['object_sha256']]
            with sealed_objects(paths, hashes) as sealed:
                command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                         '-o', destination, *sealed['paths']], pass_fds=sealed['descriptors'])
                verify_originals(paths, sealed['payloads'])
            assert not command([tools['nm']['path'], '-u', destination])
            return dict(library=identity(destination),
                        text_binding=native.text_bindings({native.EXPORT: caller}, destination))
        original_library, original_function, reread_original = load_function(built['shared_library']['path'])
        retained_libraries = [(original_library, reread_original)]
        seed = secrets.token_bytes(32); (output / 'seed.bin').write_bytes(seed)
        report['seed'] = identity(output / 'seed.bin')
        native.write_json(output / 'case-inventory.json', inventory(seed))
        report['case_inventory'] = identity(output / 'case-inventory.json')
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb',
                              compresslevel=6, mtime=0)
        def journal(row):
            with (output / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, sort_keys=True) + '\n')
        def execute(case, *, chosen=None, expect_difference=False):
            label, before, lengths = case['name'], case['before'], case['lengths']
            roots = [Root(raw) for raw in before]; addresses = [root.pointer for root in roots]
            ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner))
                            for root in roots)
            assert ranges[0][1] <= ranges[1][0]
            wanted, expected = prediction(before, lengths)
            attempt = dict(name=label, lengths=list(lengths), replay_of=case['replay_of'],
                           expected_result=wanted, compiled_control=expect_difference)
            before_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='before_call'))
            call = original_function if chosen is None else chosen
            result = int(call(*(value for root, size in zip(roots, lengths, strict=True)
                                for value in (root.pointer, size))))
            after_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='returned', actual=result,
                         output_sha256=[sha(raw) for raw in after_guarded]))
            actual = [root.read() for root in roots]
            equal = result == wanted and actual == expected
            assert equal is not expect_difference, (label, result, wanted)
            row = dict(attempt, addresses=addresses, allocation_ranges=ranges, actual=result,
                before_guarded_hex=[raw.hex() for raw in before_guarded],
                after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row, sort_keys=True) + '\n').encode()); trace.flush()
            if expect_difference:
                report['compiled_control_calls'] += 1
                return dict(name=label, detected=True, normal_return=True, actual=result,
                    expected=wanted, guards_unchanged=True,
                    actual_root_sha256=[sha(raw) for raw in actual],
                    expected_root_sha256=[sha(raw) for raw in expected])
            for at, size in PRESERVED:
                assert actual[0][at:at + size] == before[0][at:at + size]
            report['cases'].append(dict(name=label, result=result, lengths=list(lengths),
                replay_of=case['replay_of'], complete_root_bytes_compared=768,
                guard_bytes_compared=128))
            return actual
        outputs = {}
        for case in planned_cases(seed):
            if case['replay_of'] is not None:
                assert case['before'] == outputs[case['replay_of']]
                case['before'] = outputs[case['replay_of']]
            report['attempted_guarded_calls'] += 1
            outputs[case['name']] = execute(case)
        assert len(report['cases']) == report['attempted_guarded_calls'] == 155
        report['compiled_controls'] = []
        source = native.SOURCE.read_bytes()
        for index, (label, old, new, lengths) in enumerate(controls()):
            old, new = old.encode(), new.encode()
            assert source.count(old) == 1 and old != new, label
            changed = source.replace(old, new, 1)
            directory = output / f'control-{index}'; directory.mkdir()
            print(json.dumps(dict(stage='compile_control', name=label, index=index)), flush=True)
            compiled = native.unified.strict.compile_twice(
                Path(built['compilers']['disjoint']['path']), directory, 'control', changed)
            assert compiled['abi'] == built['caller']['abi']
            linked = link_control(compiled, directory / 'control.so')
            library, function, reread = load_function(linked['library']['path'])
            retained_libraries.append((library, reread))
            report['attempted_control_calls'] += 1
            result = execute(control_case(seed, label, lengths), chosen=function, expect_difference=True)
            report['compiled_controls'].append(dict(result, native=compiled, linked=linked,
                source_change=dict(before=old.decode(), after=new.decode())))
        report['protected_shapes'] = protected_shapes(original_function, output)
        trace.close(); trace = None
        replay = verify_saved(output / 'calls.jsonl.gz')
        assert replay['guarded_original_calls'] == 155 and replay['guarded_shape_refusals'] == 11
        assert replay['boundary_replays'] == 32
        assert replay['compiled_control_calls'] == report['compiled_control_calls'] == len(controls()) == 21
        assert report['attempted_control_calls'] == 21
        native.verify(built)
        assert identity(args.native_report) == report['native_report']
        for library, check_loaded in retained_libraries:
            check_loaded()
        for row in report['compiled_controls']:
            compiled = row['native']; path = Path(compiled['path'])
            assert identity(row['linked']['library']['path']) == row['linked']['library']
            assert sha(path.read_bytes()) == compiled['object_sha256']
            assert sha(path.with_suffix('.hepta').read_bytes()) == compiled['source_sha256']
            assert compiled['compiler_sha256'] == built['compilers']['disjoint']['sha256']
            assert native.abi_records(path) == compiled['abi'] == built['caller']['abi']
            assert native.text_bindings({native.EXPORT: compiled},
                row['linked']['library']['path']) == row['linked']['text_binding']
            for generation in range(2):
                assert path.with_name(f'control.compile-{generation}.stdout').read_bytes() == path.read_bytes()
                assert path.with_name(f'control.compile-{generation}.stderr').read_bytes() == b''
        assert set(inputs) == {str(path.relative_to(ROOT)) for path in source_paths()}
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        for row in tools.values():
            assert identity(row['path']) == row
        for row in commands:
            assert identity(row['stdout']['path']) == row['stdout']
            assert identity(row['stderr']['path']) == row['stderr']
        assert identity(output / 'seed.bin') == report['seed']
        assert identity(output / 'case-inventory.json') == report['case_inventory']
        report.update(status='PASS', actual_coordinator_calls=166,
            guarded_original_calls=155, protected_bad_shape_calls=11,
            successful_guarded_calls=144, guarded_shape_refusals=11,
            primary_matrix_cases=112, boundary_replays=32,
            compiled_normal_return_controls=21, total_native_coordinator_calls=187,
            complete_root_bytes_per_guarded_call=768, guard_bytes_per_guarded_call=128,
            complete_root_bytes_compared=768*155, guard_bytes_compared=128*155,
            unchanged_runtime_bytes_per_call=488,
            independent_trace_readback=replay, trace=identity(output / 'calls.jsonl.gz'),
            attempts=identity(output / 'attempts.jsonl'),
            protected_trace=identity(output / 'protected-shapes.json'),
            protected_attempts=identity(output / 'protected-attempts.jsonl'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiled_controls_not_added_to_production_call_count=True,
            full_runtime_binding_and_stack_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if trace is not None:
            trace.close()
        native.write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'actual_coordinator_calls',
        'guarded_original_calls', 'protected_bad_shape_calls', 'compiled_normal_return_controls',
        'total_native_coordinator_calls', 'guest_executions')}))


if __name__ == '__main__':
    main()
