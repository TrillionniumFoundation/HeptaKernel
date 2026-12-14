#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify anon-start sequencing through a controlled host-only import.

The complete privileged VM owner is deliberately not linked or executed here.
Real anonymous initialization and publication require the separate guest gate.
"""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Anon-start tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_anon_start_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
SIZES = (65600, 16)
COUNTS = (0, 1, MASK - 1, MASK)
STATUSES = (0, 1, 2, 3, 4, 1 << 31, 1 << 32, (1 << 32) + 5,
            1 << 63, (1 << 63) + (1 << 32) + 7, MASK - 21, MASK)
DOUBLE = ROOT / 'tests/fixtures/disk_init_anon_start_double.c'
sha, identity, elf = native.sha, native.identity, native.contract.elf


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


def prediction(before, lengths, configuration, addresses):
    """Independent sequencing model; not an anonymous-memory provider model."""
    assert tuple(map(len, before)) == SIZES and len(addresses) == 2
    system, observation = map(bytearray, before)
    if tuple(lengths) != SIZES:
        return MASK - 21, list(map(bytes, before)), [0] * 20
    status, payload = configuration
    assert 0 <= status <= MASK and 0 <= payload <= MASK
    old_status = word(observation, 8)
    put(observation, 0, word(observation, 0) + 1)
    system_address, observation_address = addresses
    observed = [1, 0, word(observation, 0), old_status, 12288, 12288, 40960,
                word(system, 40960), word(system, 53240), word(system, 53312),
                word(system, 65592), word(system, 0), word(system, 40952),
                system_address, observation_address, status,
                system_address + 40960, system_address + 53312, system_address,
                word(system, 53248)]
    put(system, 0, payload)
    put(system, 8192, MASK ^ status)
    put(system, 40952, 0xfedcba9876543210)
    put(observation, 8, status)
    return status, [bytes(system), bytes(observation)], observed


def load_function(path):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 2
    function.restype = C.c_uint64
    library.configure.argtypes = [C.c_void_p] * 2 + [C.c_uint64, C.c_uint64]
    library.configure.restype = None
    library.observations.argtypes = []
    library.observations.restype = C.c_void_p
    parsed = elf(path.read_bytes())
    section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def source_paths():
    paths = {Path(__file__).resolve(), DOUBLE, *native.source_paths()}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def verify_saved(path):
    """Read every saved byte again, without executing HIA or adding call credit."""
    production = controls = observed_imports = shape_refusals = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            before_guarded = [bytes.fromhex(value) for value in row['before_guarded_hex']]
            after_guarded = [bytes.fromhex(value) for value in row['after_guarded_hex']]
            assert len(before_guarded) == len(after_guarded) == 2
            for raw, size in zip(before_guarded + after_guarded, SIZES * 2, strict=True):
                assert len(raw) == size + 64
                assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
            before = [raw[32:-32] for raw in before_guarded]
            expected_status, expected, expected_observations = prediction(
                before, row['lengths'], row['configuration'], row['addresses'])
            ranges = row['allocation_ranges']
            assert len(ranges) == 2 and ranges == sorted(ranges)
            assert ranges[0][1] <= ranges[1][0]
            assert sorted((address - 32, address + size + 32)
                          for address, size in zip(row['addresses'], SIZES, strict=True)) == [
                              tuple(interval) for interval in ranges]
            equal = (row['actual'] == expected_status and
                     after_guarded == [Root.guarded(raw) for raw in expected] and
                     row['observations'] == expected_observations)
            assert equal is not row['compiled_control']
            if row['compiled_control']:
                controls += 1
            else:
                reached = tuple(row['lengths']) == SIZES
                assert row['provider_calls_expected'] == int(reached)
                assert row['observations'][0] == int(reached)
                production += 1
                observed_imports += row['observations'][0]
                shape_refusals += not reached
    return dict(production_coordinator_calls=production, compiled_control_calls=controls,
                observed_controlled_import_calls=observed_imports, shape_refusals=shape_refusals,
                complete_guarded_roots_replayed=True, native_calls_added=0,
                original_privileged_provider_calls=0)


def controls():
    call = '  status:u64 = call(pool,claim,context) {"function":"native_disk_init_anon_init"}'
    return [
        ('accept-wrong-system-size', 'system_wanted:usize = const() {"value":65600}',
         'system_wanted:usize = const() {"value":65601}', (65601, 16)),
        ('accept-wrong-observation-size', 'observation_wanted:usize = const() {"value":16}',
         'observation_wanted:usize = const() {"value":17}', (65600, 17)),
        ('wrong-count-increment', 'one:u64 = const() {"value":1}',
         'one:u64 = const() {"value":2}', SIZES),
        ('reset-count', 'next:u64 = int.add.wrap(count,one)',
         'next:u64 = const() {"value":1}', SIZES),
        ('wrong-pool-base', 'pool_at:usize = const() {"value":40960}',
         'pool_at:usize = const() {"value":40961}', SIZES),
        ('wrong-pool-size', 'pool_bytes:usize = const() {"value":12288}',
         'pool_bytes:usize = const() {"value":12280}', SIZES),
        ('wrong-claim-base', 'claim_at:usize = const() {"value":53312}',
         'claim_at:usize = const() {"value":53304}', SIZES),
        ('wrong-claim-size', 'claim_bytes:usize = const() {"value":12288}',
         'claim_bytes:usize = const() {"value":12280}', SIZES),
        ('wrong-context-size', 'context_bytes:usize = const() {"value":40960}',
         'context_bytes:usize = const() {"value":40952}', SIZES),
        ('discard-provider-status', call, call.replace('status:u64', 'discarded:u64') +
         '\n  status:u64 = const() {"value":0}', SIZES),
        ('truncate-provider-status', call, call.replace('status:u64', 'wide_status:u64') +
         '\n  narrow_status:u32 = int.cast(wide_status) {"mode":"wrap"}' +
         '\n  status:u64 = int.cast(narrow_status) {"mode":"wrap"}', SIZES),
        ('omit-status-publication',
         'stored:u32 = call(init_observation,status_at,status) {"function":"anon_start_write_word"}',
         'stored:u32 = const() {"value":0}', SIZES),
        ('discard-return-status', '  ret(status)',
         '  wrong_return:u64 = const() {"value":0}\n  ret(wrong_return)', SIZES),
        ('clear-context-before-provider',
         '  pool:readbuf = borrow.read_range(init_system,pool_at,pool_bytes)',
         '  clear_at:usize = const() {"value":0}\n  clear_zero:u8 = const() {"value":0}\n' +
         '  _ = buffer.store(init_system,clear_at,clear_zero)\n' +
         '  pool:readbuf = borrow.read_range(init_system,pool_at,pool_bytes)', SIZES),
        ('omit-count-publication',
         'counted:u32 = call(begin_observation,count_at,next) {"function":"anon_start_write_word"}',
         'counted:u32 = const() {"value":0}', SIZES),
        ('publish-status-too-early', '  jump initialize(begin_system,begin_observation)',
         '  early_at:usize = const() {"value":8}\n  early_status:u64 = const() {"value":0}\n' +
         '  early_stored:u32 = call(begin_observation,early_at,early_status) {"function":"anon_start_write_word"}\n' +
         '  jump initialize(begin_system,begin_observation)', SIZES),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-anon-start-host.v1', status='FAIL',
                  output=str(output), runtime_qualified=False, guest_executions=0,
                  actual_privileged_provider_calls=0, full_linux_acceptance='HOLD',
                  attempted_controlled_calls=0, compiled_control_calls=0, cases=[])
    trace = None
    try:
        built = native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report'] = identity(args.native_report)
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        report['source_inputs'] = inputs
        tools = {}
        for name in ('cc', 'ld', 'nm'):
            path = shutil.which(name)
            assert path is not None, name
            tools[name] = identity(Path(path).resolve())
        tools['python'] = identity(Path(sys.executable).resolve())
        report['tools'] = tools
        commands = []
        report['commands'] = commands
        def command(argv, *, pass_fds=()):
            argv = list(map(str, argv))
            run = subprocess.run(argv, capture_output=True, timeout=60, pass_fds=pass_fds)
            at = len(commands)
            stdout, stderr = output / f'command-{at}.stdout', output / f'command-{at}.stderr'
            stdout.write_bytes(run.stdout)
            stderr.write_bytes(run.stderr)
            commands.append(dict(argv=argv, returncode=run.returncode,
                                 stdout=identity(stdout), stderr=identity(stderr)))
            assert run.returncode == 0 and not run.stderr, commands[-1]
            return run.stdout
        double_object = output / 'provider-observer.o'
        command([tools['cc']['path'], '-O2', '-fPIC', '-ffreestanding', '-fno-builtin',
                 '-fno-stack-protector', '-Wall', '-Wextra', '-Werror',
                 '-c', DOUBLE, '-o', double_object])
        double_identity = identity(double_object)
        def link_control(caller, destination):
            paths = [Path(caller['path']), double_object]
            hashes = [caller['object_sha256'], double_identity['sha256']]
            with sealed_objects(paths, hashes) as sealed:
                command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                         '-o', destination, *sealed['paths']], pass_fds=sealed['descriptors'])
                verify_originals(paths, sealed['payloads'])
            assert not command([tools['nm']['path'], '-u', destination])
            binding = native.contract.linked_binding(paths[0].read_bytes(), destination,
                                                    imports=native.IMPORTS, exports=native.EXPORTS)
            return dict(library=identity(destination), text_binding=binding)
        controlled_path = output / 'controlled-import.so'
        linked = link_control(built['caller'], controlled_path)
        report['controlled_library'] = linked
        report['controlled_import_kind'] = 'host-only C observer; original privileged VM owner absent'
        double, function, reread = load_function(controlled_path)
        retained_libraries = [(double, reread)]
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        report['seed'] = identity(output / 'seed.bin')
        def initial(label, count=0, previous=MASK):
            system = bytearray(hashlib.shake_256(seed + label.encode()).digest(SIZES[0]))
            system[0] = 0x5a
            observation = bytearray(16)
            put(observation, 0, count)
            put(observation, 8, previous)
            return [bytes(system), bytes(observation)]
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb', mtime=0)
        def journal(row):
            with (output / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, sort_keys=True) + '\n')
        def execute(label, before, *, lengths=SIZES, config=(0, 0), chosen=None, observer=None,
                    expect_difference=False):
            roots = [Root(raw) for raw in before]
            addresses = [root.pointer for root in roots]
            ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner))
                            for root in roots)
            assert ranges[0][1] <= ranges[1][0]
            expected_status, expected, expected_observations = prediction(before, lengths, config, addresses)
            call, observer = (function if chosen is None else chosen), (double if observer is None else observer)
            observer.configure(*addresses, *config)
            before_guarded = [root.owner.raw for root in roots]
            attempt = dict(name=label, lengths=list(lengths), configuration=config,
                           expected_result=expected_status, compiled_control=expect_difference)
            journal(dict(attempt, stage='before_call'))
            result = int(call(*(value for root, size in zip(roots, lengths, strict=True)
                                for value in (root.pointer, size))))
            after_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='returned', actual=result,
                         output_sha256=[sha(raw) for raw in after_guarded]))
            actual = [root.read() for root in roots]
            observations = list(struct.unpack('<20Q', C.string_at(observer.observations(), 160)))
            equal = result == expected_status and actual == expected and observations == expected_observations
            assert equal is not expect_difference, (label, result, expected_status,
                [i for i, (a, b) in enumerate(zip(actual, expected)) if a != b],
                observations, expected_observations)
            reached = int(tuple(lengths) == SIZES)
            row = dict(name=label, lengths=list(lengths), configuration=config, addresses=addresses,
                       allocation_ranges=ranges, actual=result, observations=observations,
                       provider_calls_expected=reached, compiled_control=expect_difference,
                       before_guarded_hex=[raw.hex() for raw in before_guarded],
                       after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row, sort_keys=True) + '\n').encode())
            trace.flush()
            if expect_difference:
                report['compiled_control_calls'] += 1
                return dict(name=label, detected=True, normal_return=True,
                            actual=result, expected=expected_status, guards_unchanged=True,
                            actual_root_sha256=[sha(raw) for raw in actual],
                            expected_root_sha256=[sha(raw) for raw in expected],
                            observations=observations, expected_observations=expected_observations)
            assert actual[0][40960:] == before[0][40960:]
            assert observations[0] == reached and observations[1] == 0
            report['cases'].append(dict(name=label, result=result, provider='controlled-C-import',
                provider_calls_observed=observations[0], lengths=list(lengths),
                complete_root_bytes_compared=sum(SIZES), guard_bytes_compared=128))
            return actual
        for status in STATUSES:
            for count in COUNTS:
                for previous in (0, 0xfedcba9876543210):
                    name = f'controlled-{status}-{count}-{previous}'
                    before = initial(name, count, previous)
                    payload = status ^ count ^ 0x123456789abcdef0
                    report['attempted_controlled_calls'] += 1
                    execute(name, before, config=(status, payload))
        bad_shapes = []
        for index, size in enumerate(SIZES):
            for bad in (0, size - 1, size + 1, MASK):
                lengths = list(SIZES)
                lengths[index] = bad
                bad_shapes.append(tuple(lengths))
        bad_shapes.extend(((0, 0), (65601, 17), (MASK, MASK)))
        assert len(set(bad_shapes)) == len(bad_shapes) == 11
        for lengths in bad_shapes:
            name = 'shape-' + '-'.join(map(str, lengths))
            before = initial(name, MASK, 0x1234567887654321)
            report['attempted_controlled_calls'] += 1
            execute(name, before, lengths=lengths, config=(0x8000000100000007, 0x5a5a5a5a5a5a5a5a))
        production_calls = len(report['cases'])
        assert production_calls == 107
        report['compiled_controls'] = []
        original = native.SOURCE.read_bytes()
        for index, (label, old, new, lengths) in enumerate(controls()):
            old, new = old.encode(), new.encode()
            assert original.count(old) == 1 and old != new, label
            changed = original.replace(old, new, 1)
            compiled = native.compile_source(output / f'control-{index}', built['compiler']['path'],
                                             changed, name='control')
            linked_control = link_control(compiled, output / f'control-{index}.so')
            library, function_control, reread_control = load_function(linked_control['library']['path'])
            retained_libraries.append((library, reread_control))
            before = initial('control-' + label, MASK, 0x1234567887654321)
            observed = execute(label, before, lengths=lengths,
                config=(0x8000000100000007, 0x23456789abcdef01),
                chosen=function_control, observer=library, expect_difference=True)
            report['compiled_controls'].append(dict(observed, native=compiled, linked=linked_control,
                source_change=dict(before=old.decode(), after=new.decode())))
        trace.close()
        trace = None
        replay = verify_saved(output / 'calls.jsonl.gz')
        assert replay['production_coordinator_calls'] == production_calls == 107
        assert replay['observed_controlled_import_calls'] == 96 and replay['shape_refusals'] == 11
        assert replay['compiled_control_calls'] == report['compiled_control_calls'] == len(controls()) == 16
        native.verify(built)
        assert identity(args.native_report) == report['native_report']
        assert identity(controlled_path) == linked['library']
        assert native.contract.linked_binding(Path(built['caller']['path']).read_bytes(), controlled_path,
            imports=native.IMPORTS, exports=native.EXPORTS) == linked['text_binding']
        assert identity(double_object) == double_identity
        for library, check_loaded in retained_libraries:
            check_loaded()
        for row in report['compiled_controls']:
            compiled = row['native']
            assert identity(row['linked']['library']['path']) == row['linked']['library']
            assert identity(compiled['source']['path']) == compiled['source']
            raw = Path(compiled['path']).read_bytes()
            assert sha(raw) == compiled['object_sha256'] and compiled['compiler'] == built['compiler']
            assert native.contract.inspect_object(raw, imports=native.IMPORTS,
                exports=native.EXPORTS) == compiled['contract']
            assert native.contract.linked_binding(raw, row['linked']['library']['path'],
                imports=native.IMPORTS, exports=native.EXPORTS) == row['linked']['text_binding']
            for generation in range(2):
                assert Path(compiled['path']).with_name(f'compile-{generation}.stdout').read_bytes() == raw
                assert Path(compiled['path']).with_name(f'compile-{generation}.stderr').read_bytes() == b''
        assert set(inputs) == {str(path.relative_to(ROOT)) for path in source_paths()}
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        for row in tools.values():
            assert identity(row['path']) == row
        for row in commands:
            assert identity(row['stdout']['path']) == row['stdout']
            assert identity(row['stderr']['path']) == row['stderr']
        report.update(status='PASS', actual_coordinator_calls=107,
            observed_controlled_import_calls=96, controlled_shape_refusals=11,
            compiled_normal_return_controls=16, complete_root_bytes_compared=sum(SIZES)*107,
            guard_bytes_compared=128*107, unchanged_readonly_and_header_bytes_per_call=24640,
            independent_trace_readback=replay, trace=identity(output / 'calls.jsonl.gz'),
            attempts=identity(output / 'attempts.jsonl'), test_double_object=double_identity,
            original_privileged_provider_not_linked=True, original_privileged_provider_calls=0,
            all_source_tools_native_inputs_loaded_text_and_saved_roots_reread=True,
            compiled_controls_not_added_to_production_call_count=True,
            complete_runtime_stack_and_privileged_guest_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if trace is not None:
            trace.close()
        native.write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'actual_coordinator_calls',
        'observed_controlled_import_calls', 'controlled_shape_refusals',
        'compiled_normal_return_controls', 'actual_privileged_provider_calls', 'guest_executions')}))


if __name__ == '__main__':
    main()
