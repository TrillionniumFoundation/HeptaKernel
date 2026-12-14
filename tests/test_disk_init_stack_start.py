#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify native stack-start ordering, complete roots and refusal forwarding."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import random
import secrets
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Stack-start tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_stack_start_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
SIZES = (512, 88, 4096)
COUNTS = (0, 1, MASK - 1, MASK)
DEFAULT = (0x40002000, 0x40000180, 0x40000040, 56, 2)
DOUBLE = ROOT / 'tests/fixtures/disk_init_stack_start_double.c'
sha, identity = native.sha, native.identity


def word(raw, at):
    return struct.unpack_from('<Q', raw, at)[0]


def put(raw, at, value):
    struct.pack_into('<Q', raw, at, value & MASK)


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(v & MASK for v in values))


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


def prediction(before, lengths, config=None, addresses=None):
    """Independent fixed-layout model, including the observed import boundary."""
    runtime, startup, page = map(bytearray, before)
    if tuple(lengths) != SIZES:
        return MASK - 21, list(map(bytes, before)), [0] * 16 if config is not None else None
    old_runtime = bytes(runtime)
    put(runtime, 16, 9)
    put(runtime, 96, word(runtime, 96) + 1)
    observations = None
    if config is not None:
        status, rsp, payload_bytes = config
        assert 0 <= status < 1 << 32 and addresses is not None and len(addresses) == 3
        observations = [1, 0, 9, word(runtime, 96), word(old_runtime, 176),
                        40, 4096, 16, word(startup, 32), word(startup, 64),
                        word(startup, 72), word(startup, 80), *addresses, status]
        page[0], page[2047], page[4095] = 0xa1, 0xb2, 0xc3
        startup[72:88] = words(rsp, payload_bytes)
    else:
        base, entry, phdr, phentsize, phnum = struct.unpack_from('<5Q', startup, 32)
        valid = (0 < base <= (1 << 47) - 4096 and base % 4096 == 0
                 and 4096 <= entry < (1 << 47)
                 and 4096 <= phdr <= (1 << 47) - 8192
                 and phentsize == 56 and 1 <= phnum <= 128)
        if valid:
            valid = (not base <= entry < base + 4096
                     and (phdr + phnum * 56 <= base or phdr >= base + 4096))
        status = 0 if valid else 3
        if valid:
            page[:] = bytes(4096)
            page[3904:4032] = words(1, base + 4032, 0, 0, 3, phdr, 4, 56,
                                   5, phnum, 6, 4096, 9, entry, 0, 0)
            page[4032:4042] = b'/bin/init\0'
            startup[72:88] = words(base + 3904, 192)
    if status == 0:
        put(runtime, 176, word(startup, 72))
        put(runtime, 16, 10)
    return status, [bytes(runtime), bytes(startup), bytes(page)], observations


def load_function(path):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 3
    function.restype = C.c_uint64
    parsed = native.elf(path.read_bytes())
    section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def configure_double(library):
    library.configure.argtypes = [C.c_void_p] * 3 + [C.c_uint32, C.c_uint64, C.c_uint64]
    library.configure.restype = None
    library.observations.argtypes = []
    library.observations.restype = C.c_void_p


def source_paths():
    paths = {Path(__file__).resolve(), DOUBLE, *native.own_source_paths()}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def verify_saved(path):
    """Replay retained observations only; this function executes no native code."""
    cases = real = controlled = original_admitted = observed_imports = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            before_guarded = [bytes.fromhex(value) for value in row['before_guarded_hex']]
            after_guarded = [bytes.fromhex(value) for value in row['after_guarded_hex']]
            assert len(before_guarded) == len(after_guarded) == 3
            before = [raw[32:-32] for raw in before_guarded]
            assert tuple(map(len, before)) == SIZES
            for raw, size in zip(before_guarded + after_guarded, SIZES * 2, strict=True):
                assert len(raw) == size + 64
                assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
            expected_status, expected, expected_observations = prediction(
                before, row['lengths'], row['configuration'], row['addresses'])
            assert row['actual'] == expected_status
            assert after_guarded == [Root.guarded(raw) for raw in expected]
            assert row['observations'] == expected_observations
            assert all(a[1] <= b[0] for a, b in zip(row['allocation_ranges'], row['allocation_ranges'][1:]))
            cases += 1
            real += row['configuration'] is None
            controlled += row['configuration'] is not None
            original_admitted += row['configuration'] is None and tuple(row['lengths']) == SIZES
            if row['configuration'] is not None:
                observed_imports += row['observations'][0]
    return dict(cases=cases, original_graph_coordinator_calls=real,
                controlled_graph_coordinator_calls=controlled,
                original_provider_admitted_calls=original_admitted,
                observed_controlled_import_calls=observed_imports,
                complete_guarded_roots_replayed=True, native_calls_added=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-stack-start-host.v1', status='FAIL',
                  output=str(output), runtime_qualified=False, guest_executions=0,
                  full_linux_acceptance='HOLD', attempted_real_calls=0,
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
            stdout = output / f'command-{at}.stdout'
            stderr = output / f'command-{at}.stderr'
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
        double_hash = sha(double_object.read_bytes())
        def link_control(caller, destination):
            paths = [Path(caller), double_object]
            hashes = [sha(paths[0].read_bytes()), double_hash]
            with sealed_objects(paths, hashes) as sealed:
                command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                         '-o', destination, *sealed['paths']], pass_fds=sealed['descriptors'])
                verify_originals(paths, sealed['payloads'])
            assert not command([tools['nm']['path'], '-u', destination])
            return identity(destination)
        controlled_path = output / 'controlled-import.so'
        report['controlled_library'] = link_control(built['caller']['path'], controlled_path)
        report['controlled_import_kind'] = 'host-only C observer; no original-provider execution credit'
        library, function, reread = load_function(built['shared_library']['path'])
        double, controlled, reread_double = load_function(controlled_path)
        configure_double(double)
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        report['seed'] = identity(output / 'seed.bin')
        def initial(label, values=DEFAULT, count=0):
            runtime = bytearray(hashlib.shake_256(seed + label.encode() + b'runtime').digest(512))
            startup = bytearray(hashlib.shake_256(seed + label.encode() + b'startup').digest(88))
            page = hashlib.shake_256(seed + label.encode() + b'page').digest(4096)
            put(runtime, 96, count)
            startup[32:72] = words(*values)
            return [bytes(runtime), bytes(startup), page]
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb', mtime=0)
        def journal(row):
            with (output / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, sort_keys=True) + '\n')
        def execute(label, before, *, lengths=SIZES, config=None, chosen=None, observer=None,
                    expect_difference=False):
            roots = [Root(raw) for raw in before]
            addresses = [root.pointer for root in roots]
            ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner))
                            for root in roots)
            assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
            expected_status, expected, expected_observations = prediction(before, lengths, config, addresses)
            call = function if config is None else controlled
            observer = double if config is not None and observer is None else observer
            if chosen is not None:
                call = chosen
            if config is not None:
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
            observations = (list(struct.unpack('<16Q', C.string_at(observer.observations(), 128)))
                            if config is not None else None)
            equal = result == expected_status and actual == expected and observations == expected_observations
            if expect_difference:
                assert not equal, (label, 'compiled wrong coordinator escaped the oracle')
                report['compiled_control_calls'] += 1
                return dict(name=label, detected=True, actual=result, expected=expected_status,
                            actual_root_sha256=[sha(raw) for raw in actual],
                            expected_root_sha256=[sha(raw) for raw in expected],
                            observations=observations, expected_observations=expected_observations,
                            guards_unchanged=True)
            assert equal, (label, result, expected_status,
                           [i for i, (a, b) in enumerate(zip(actual, expected)) if a != b],
                           observations, expected_observations)
            assert actual[1][:72] == before[1][:72]
            row = dict(name=label, lengths=list(lengths), configuration=config, addresses=addresses,
                       allocation_ranges=ranges, actual=result, observations=observations,
                       before_guarded_hex=[raw.hex() for raw in before_guarded],
                       after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row, sort_keys=True) + '\n').encode())
            trace.flush()
            report['cases'].append(dict(name=label, result=result,
                                       provider='original-HIA' if config is None else 'controlled-C-import',
                                       lengths=list(lengths), complete_root_bytes_compared=sum(SIZES),
                                       guard_bytes_compared=192))
            return actual
        base = DEFAULT[0]
        accepted = [DEFAULT, (4096, 8192, 12288, 56, 1),
                    ((1 << 47) - 4096, 4096, 8192, 56, 128),
                    (base, DEFAULT[1], base - 112, 56, 2),
                    (base, DEFAULT[1], base - 7168, 56, 128),
                    (base, DEFAULT[1], base + 4096, 56, 2),
                    (base, 4096, (1 << 47) - 8192, 56, 128)]
        rng = random.Random(int.from_bytes(seed, 'little'))
        for _ in range(16):
            accepted.append((rng.randrange(2, 0x10000) * 4096, 0x40000180 + rng.randrange(512),
                             0x40000040, 56, rng.randrange(1, 129)))
        accepted.append((0x601000, 0x4000b0, 0x400040, 56, 2))
        for index, values in enumerate(accepted):
            name = f'real-accepted-{index}'
            before = initial(name, values, COUNTS[index % 4])
            report['attempted_real_calls'] += 1
            execute(name, before)
        invalid = (
            (0, (0, 1, 4095, 4097, 1 << 47, (1 << 64) - 4096)),
            (1, (0, 4095, 1 << 47, base, base + 4095)),
            (2, (0, 4095, (1 << 47) - 8192 + 1, MASK, base - 111, base + 4095)),
            (3, (0, 55, 57)), (4, (0, 129, MASK)),
        )
        invalid_count = 0
        for field, values in invalid:
            for value in values:
                request = list(DEFAULT)
                request[field] = value
                name = f'real-refusal-{field}-{value}'
                before = initial(name, request, COUNTS[invalid_count % 4])
                report['attempted_real_calls'] += 1
                execute(name, before)
                invalid_count += 1
        for status in (0, 1, 2, 3, 1 << 31, (1 << 32) - 1):
            for count in COUNTS:
                for rsp in (0, 0xfedcba9876543210):
                    name = f'controlled-{status}-{count}-{rsp}'
                    before = initial(name, count=count)
                    config = (status, rsp, 0x80000000000000c0)
                    report['attempted_controlled_calls'] += 1
                    execute(name, before, config=config)
        shape_rows = []
        for root, required in enumerate(SIZES):
            for size in (0, 1, required - 1, required + 1, MASK):
                lengths = list(SIZES)
                lengths[root] = size
                shape_rows.append((f'{root}-{size}', tuple(lengths)))
        shape_rows.append(('all', (0, 0, 0)))
        for label, lengths in shape_rows:
            for use_double in (False, True):
                name = f'{"controlled" if use_double else "real"}-shape-{label}'
                config = (0, MASK, MASK) if use_double else None
                report['attempted_controlled_calls' if use_double else 'attempted_real_calls'] += 1
                execute(name, initial(name, count=MASK), lengths=lengths, config=config)
        assert len(accepted) == 24 and invalid_count == 23 and len(shape_rows) == 16
        assert (report['attempted_real_calls'], report['attempted_controlled_calls']) == (63, 64)
        trace.close()
        trace = None
        source = native.SOURCE.read_bytes()
        controls = [
            ('phase-before', b'  phase:u64 = const() {"value":9}', b'  phase:u64 = const() {"value":8}', 0),
            ('phase-after', b'  final_phase:u64 = const() {"value":10}', b'  final_phase:u64 = const() {"value":11}', 0),
            ('counter', b'  one:u64 = const() {"value":1}', b'  one:u64 = const() {"value":0}', 0),
            ('receipt-word', b'  result_at:usize = const() {"value":72}', b'  result_at:usize = const() {"value":80}', 0),
            ('rsp-destination', b'  pointer_at:usize = const() {"value":176}', b'  pointer_at:usize = const() {"value":184}', 0),
            # Keep both blocks reachable so the control exercises native
            # execution instead of only an unreachable-block parser refusal.
            ('accept-refusal-one', b'  zero:u64 = const() {"value":0}',
             b'  zero:u64 = const() {"value":1}', 1),
        ]
        report['compiled_controls'] = []
        retained_libraries = []
        for name, old, new, status in controls:
            assert source.count(old) == 1, name
            directory = output / ('control-' + name)
            directory.mkdir()
            compiled = native.unified.strict.compile_twice(
                Path(built['compilers']['disjoint']['path']), directory, name, source.replace(old, new, 1))
            shared = directory / 'control.so'
            linked = link_control(compiled['path'], shared)
            control_library, control, reread_control = load_function(shared)
            configure_double(control_library)
            retained_libraries.append((control_library, reread_control))
            before = initial('control-' + name, count=MASK)
            observation = execute(name, before, config=(status, 0xfedcba9876543210, 0x80000000000000c0),
                                  chosen=control, observer=control_library, expect_difference=True)
            reread_control()
            report['compiled_controls'].append(dict(observation, native=compiled, library=linked,
                                                    source_change=dict(before=old.decode(), after=new.decode())))
        assert report['compiled_control_calls'] == len(controls) == 6
        replay = verify_saved(output / 'calls.jsonl.gz')
        assert replay['cases'] == len(report['cases']) == 127
        assert (replay['original_graph_coordinator_calls'], replay['controlled_graph_coordinator_calls']) == (63, 64)
        assert (replay['original_provider_admitted_calls'], replay['observed_controlled_import_calls']) == (47, 48)
        reread()
        reread_double()
        native.verify(built)
        assert identity(args.native_report) == report['native_report']
        assert identity(controlled_path) == report['controlled_library']
        assert sha(double_object.read_bytes()) == double_hash
        for _, check_loaded in retained_libraries:
            check_loaded()
        for row in report['compiled_controls']:
            assert identity(row['library']['path']) == row['library']
            compiled_path = Path(row['native']['path'])
            assert sha(compiled_path.read_bytes()) == row['native']['object_sha256']
            assert sha(compiled_path.with_suffix('.hepta').read_bytes()) == row['native']['source_sha256']
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        for row in tools.values():
            assert identity(row['path']) == row
        report.update(status='PASS', real_coordinator_calls=63, controlled_coordinator_calls=64,
                      actual_coordinator_calls=127, accepted_real_calls=24, value_refusals=23,
                      real_shape_refusals=16, controlled_shape_refusals=16,
                      original_provider_admitted_calls=47, observed_controlled_import_calls=48,
                      complete_root_bytes_compared=sum(SIZES) * 127, guard_bytes_compared=192 * 127,
                      production_guard_bytes_retained=True, independent_trace_readback=replay,
                      trace=identity(output / 'calls.jsonl.gz'), attempts=identity(output / 'attempts.jsonl'),
                      controlled_provider_calls_not_credited_as_originals=True,
                      compiled_controls_not_added_to_production_call_count=True,
                      all_sources_tools_native_inputs_and_loaded_text_reread=True,
                      exact_runtime_stack_proof_and_guest_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if trace is not None:
            trace.close()
        native.write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'actual_coordinator_calls',
                                                  'compiled_control_calls', 'guest_executions')}))


if __name__ == '__main__':
    main()
