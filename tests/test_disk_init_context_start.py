#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify context-start counter ordering, status publication and complete roots."""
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
    raise SystemExit('Context-start tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_context_start_build_support as native
import test_disk_init_user_context as provider_model
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
SIZES = (80, 1280)
COUNTS = (0, 1, MASK - 1, MASK)
DOUBLE = ROOT / 'tests/fixtures/disk_init_context_start_double.c'
sha, identity = native.sha, native.identity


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


def prediction(before, lengths, config=None, addresses=None):
    """Compose the independent original-provider oracle with the caller contract."""
    request, late = bytes(before[0]), bytearray(before[1])
    if tuple(lengths) != SIZES:
        return MASK - 21, list(map(bytes, before)), [0] * 16 if config is not None else None
    old_status = word(late, 1272)
    put(late, 1264, word(late, 1264) + 1)
    observations = None
    if config is None:
        status, same_request, same_startup, context = provider_model.expected(
            request, bytes(late[464:552]), bytes(late[:192]))
        assert same_request == request and same_startup == bytes(late[464:552])
        late[:192] = context
    else:
        status, payload = config
        assert 0 <= status < 1 << 32 and addresses is not None and len(addresses) == 2
        observations = [1, 0, word(late, 1264), old_status, 80, 88, 192,
                        word(request, 0), word(request, 72), word(late, 464),
                        word(late, 536), word(late, 0), word(late, 184),
                        *addresses, status]
        put(late, 0, payload)
        put(late, 88, MASK ^ status)
        put(late, 184, 0xfedcba9876543210)
    put(late, 1272, status)
    return status, [request, bytes(late)], observations


def load_function(path):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 2
    function.restype = C.c_uint64
    parsed = native.elf(path.read_bytes())
    section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def configure_double(library):
    library.configure.argtypes = [C.c_void_p] * 2 + [C.c_uint32, C.c_uint64]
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
    """Replay observations without native execution or additional call credit."""
    cases = real = controlled = original_admitted = controlled_observed = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            before_guarded = [bytes.fromhex(value) for value in row['before_guarded_hex']]
            after_guarded = [bytes.fromhex(value) for value in row['after_guarded_hex']]
            assert len(before_guarded) == len(after_guarded) == 2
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
            reached = tuple(row['lengths']) == SIZES
            assert row['provider_calls_expected'] == int(reached)
            cases += 1
            real += row['configuration'] is None
            controlled += row['configuration'] is not None
            original_admitted += reached and row['configuration'] is None
            controlled_observed += row['observations'][0] if row['configuration'] is not None else 0
    return dict(cases=cases, original_graph_coordinator_calls=real,
                controlled_graph_coordinator_calls=controlled,
                original_provider_admitted_calls=original_admitted,
                observed_controlled_import_calls=controlled_observed,
                complete_guarded_roots_replayed=True, native_calls_added=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-context-start-host.v1', status='FAIL',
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
        def initial(label, *, policy=None, startup=None, context=None, count=0, previous_status=MASK):
            request = provider_model.request() if policy is None else bytes(policy)
            records = provider_model.startup() if startup is None else bytes(startup)
            context = bytes(192) if context is None else bytes(context)
            assert (len(request), len(records), len(context)) == (80, 88, 192)
            late = bytearray(hashlib.shake_256(seed + label.encode()).digest(1280))
            late[:192] = context
            late[464:552] = records
            put(late, 1264, count)
            put(late, 1272, previous_status)
            return [request, bytes(late)]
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
            assert actual[0] == before[0] and actual[1][192:1264] == before[1][192:1264]
            reached = int(tuple(lengths) == SIZES)
            row = dict(name=label, lengths=list(lengths), configuration=config, addresses=addresses,
                       allocation_ranges=ranges, actual=result, observations=observations,
                       provider_calls_expected=reached,
                       before_guarded_hex=[raw.hex() for raw in before_guarded],
                       after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row, sort_keys=True) + '\n').encode())
            trace.flush()
            report['cases'].append(dict(name=label, result=result,
                                       provider='original-HIA' if config is None else 'controlled-C-import',
                                       provider_calls_expected=reached, lengths=list(lengths),
                                       complete_root_bytes_compared=sum(SIZES), guard_bytes_compared=128))
            return actual
        layouts = (
            provider_model.request(), provider_model.request(context=0x110000),
            provider_model.request(base=0x100000, top=0x140000, callback=0x1fffff,
                                   context=0x290000, irq_callback=0x1fff00),
            provider_model.request(base=0x2c0000, top=0x300000, context=0x180000, irq_state=0x170000),
            provider_model.request(context=0x2fff40), provider_model.request(callback=0x100000),
            provider_model.request(callback=0x2fffff, context=0x110000),
            provider_model.request(end=0x5df000, base=0x59f000, top=0x5df000, context=0x110000),
            provider_model.request(end=0x5df000, callback=0x400100, base=0x480000, top=0x4c0000,
                                   context=0x4f0000, irq_callback=0x400200, irq_state=0x4e0000),
            provider_model.request(end=0x5df000, base=0x440000, top=0x480000, context=0x5def40,
                                   irq_callback=0x400200, irq_state=0x4e0000),
        )
        for index, policy in enumerate(layouts):
            for offset in (0, 4095):
                name = f'real-layout-{index}-{offset}'
                before = initial(name, policy=policy, startup=provider_model.startup(0x40000000 + offset),
                                 count=COUNTS[index % 4])
                assert prediction(before, SIZES)[0] == 0
                report['attempted_real_calls'] += 1
                execute(name, before)
        high_arena = dict(end=0x5df000, callback=0x400100, base=0x480000, top=0x4c0000,
                          context=0x4f0000, irq_callback=0x400200, irq_state=0x4e0000)
        arena_boundaries = (
            ('context-last-fit', dict(context=0x5def40), 0),
            ('context-end-crossing', dict(context=0x5def50), 2),
            ('irq-state-last-fit', dict(irq_state=0x5def00), 0),
            ('irq-state-end-crossing', dict(irq_state=0x5def10), 2),
            ('syscall-stack-last-fit', dict(base=0x59f000, top=0x5df000), 0),
            ('syscall-stack-end-crossing', dict(base=0x59f010, top=0x5df010), 2),
            ('callback-last-byte', dict(callback=0x5defff), 0),
            ('callback-at-end', dict(callback=0x5df000), 2),
            ('irq-callback-last-byte', dict(irq_callback=0x5defff), 0),
            ('irq-callback-at-end', dict(irq_callback=0x5df000), 2),
            ('arena-above-ceiling', dict(end=0x5e0000), 2),
            ('arena-unaligned-end', dict(end=0x5deff0), 2),
        )
        for index, (label, changed, status) in enumerate(arena_boundaries):
            values = dict(high_arena)
            values.update(changed)
            name = 'real-arena-' + label
            before = initial(name, policy=provider_model.request(**values), count=COUNTS[index % 4])
            assert prediction(before, SIZES)[0] == status
            report['attempted_real_calls'] += 1
            execute(name, before)
        for field in range(10):
            for value in (0, MASK):
                name = f'real-request-{field}-{value}'
                before = initial(name, policy=provider_model.altered_word(provider_model.request(), field, value),
                                 count=COUNTS[field % 4])
                report['attempted_real_calls'] += 1
                execute(name, before)
        for field in range(11):
            name = f'real-startup-{field}'
            records = provider_model.startup()
            changed = provider_model.altered_word(records, field, word(records, field * 8) ^ (1 << 63))
            before = initial(name, startup=changed, count=COUNTS[field % 4])
            assert prediction(before, SIZES)[0] == 3
            report['attempted_real_calls'] += 1
            execute(name, before)
        for at in range(192):
            name = f'real-dirty-context-{at}'
            context = bytearray(192)
            context[at] = 1 << (at % 8)
            before = initial(name, context=context, count=COUNTS[at % 4])
            assert prediction(before, SIZES)[0] == 4
            report['attempted_real_calls'] += 1
            execute(name, before)
        for bad_request in (False, True):
            for bad_startup in (False, True):
                for dirty in (False, True):
                    name = f'real-precedence-{bad_request}-{bad_startup}-{dirty}'
                    policy = provider_model.request()
                    records = provider_model.startup()
                    if bad_request:
                        policy = provider_model.altered_word(policy, 0, 1)
                    if bad_startup:
                        records = provider_model.altered_word(records, 9, 0)
                    context = bytes([int(dirty)]) + bytes(191)
                    before = initial(name, policy=policy, startup=records, context=context, count=MASK)
                    report['attempted_real_calls'] += 1
                    execute(name, before)
        for status in (0, 1, 2, 3, 4, 1 << 31, (1 << 32) - 1):
            for count in COUNTS:
                for previous in (0, 0xfedcba9876543210):
                    name = f'controlled-{status}-{count}-{previous}'
                    context = hashlib.shake_256(seed + name.encode()).digest(192)
                    before = initial(name, context=context, count=count, previous_status=previous)
                    report['attempted_controlled_calls'] += 1
                    execute(name, before, config=(status, 0x800000010000002a))
        shape_rows = []
        for root, required in enumerate(SIZES):
            for size in (0, 1, required - 1, required + 1, MASK):
                lengths = list(SIZES)
                lengths[root] = size
                shape_rows.append((f'{root}-{size}', tuple(lengths)))
        shape_rows.append(('all', (0, 0)))
        for label, lengths in shape_rows:
            for use_double in (False, True):
                name = f'{"controlled" if use_double else "real"}-shape-{label}'
                config = (0, MASK) if use_double else None
                report['attempted_controlled_calls' if use_double else 'attempted_real_calls'] += 1
                execute(name, initial(name, count=MASK), lengths=lengths, config=config)
        assert len(layouts) == 10 and len(shape_rows) == 11 and len(arena_boundaries) == 12
        assert (report['attempted_real_calls'], report['attempted_controlled_calls']) == (274, 67)
        trace.close()
        trace = None
        source = native.SOURCE.read_bytes()
        controls = [
            ('counter', b'  one:u64 = const() {"value":1}', b'  one:u64 = const() {"value":0}', 0),
            ('counter-offset', b'  count_at:usize = const() {"value":1264}',
             b'  count_at:usize = const() {"value":1256}', 0),
            ('status-offset', b'  status_at:usize = const() {"value":1272}',
             b'  status_at:usize = const() {"value":1256}', 0),
            ('truncate-status', b'  full_status:u64 = int.cast(status) {"mode":"wrap"}',
             b'  truncated_status:u16 = int.cast(status) {"mode":"wrap"}\n'
             b'  full_status:u64 = int.cast(truncated_status) {"mode":"wrap"}', 1 << 31),
            ('return-zero', b'  ret(full_status)',
             b'  false_success:u64 = const() {"value":0}\n  ret(false_success)', 1),
            ('preclear-status', b'  jump initialize(begin_request,begin_late)',
             b'  premature_at:usize = const() {"value":1272}\n'
             b'  premature:u64 = const() {"value":0}\n'
             b'  premature_stored:u32 = call(begin_late,premature_at,premature) {"function":"context_start_write_word"}\n'
             b'  jump initialize(begin_request,begin_late)', 0),
            ('startup-offset', b'  startup_at:usize = const() {"value":464}',
             b'  startup_at:usize = const() {"value":472}', 0),
            ('context-width', b'  context_bytes:usize = const() {"value":192}',
             b'  context_bytes:usize = const() {"value":184}', 0),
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
            before = initial('control-' + name, context=b'\xa5' * 192,
                             count=MASK, previous_status=0xfedcba9876543210)
            observation = execute(name, before, config=(status, 0x800000010000002a),
                                  chosen=control, observer=control_library, expect_difference=True)
            reread_control()
            report['compiled_controls'].append(dict(observation, native=compiled, library=linked,
                                                    source_change=dict(before=old.decode(), after=new.decode())))
        assert report['compiled_control_calls'] == len(controls) == 8
        replay = verify_saved(output / 'calls.jsonl.gz')
        assert replay['cases'] == len(report['cases']) == 341
        assert (replay['original_graph_coordinator_calls'], replay['controlled_graph_coordinator_calls']) == (274, 67)
        assert (replay['original_provider_admitted_calls'], replay['observed_controlled_import_calls']) == (263, 56)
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
        report.update(status='PASS', real_coordinator_calls=274, controlled_coordinator_calls=67,
                      actual_coordinator_calls=341, original_provider_admitted_calls=263,
                      observed_controlled_import_calls=56, original_graph_shape_refusals=11,
                      controlled_graph_shape_refusals=11, compiled_control_calls=8,
                      complete_root_bytes_compared=sum(SIZES) * 341, guard_bytes_compared=128 * 341,
                      unchanged_middle_late_bytes_per_call=1072,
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
        'original_provider_admitted_calls', 'observed_controlled_import_calls', 'compiled_control_calls',
        'guest_executions')}))


if __name__ == '__main__':
    main()
