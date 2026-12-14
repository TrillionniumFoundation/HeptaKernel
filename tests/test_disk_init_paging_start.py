#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify paging-start sequencing and unchanged architectural publication.

The original HIA provider builds table bytes in host buffers. A separate C
observer checks import-time ordering and arbitrary u32 statuses. Neither mode
executes a CR3 reload or proves physical ownership or live translation effects.
"""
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
    raise SystemExit('Paging-start tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_paging_start_build_support as native
import test_disk_init_user_paging as architectural
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
SIZES = (184240, 32)
REQUEST, TABLES, COUNT, STATUS = 57264, 126896, 272, 280
PRESERVED = ((0, 272), (288, 126608), (151472, 32768))
COUNTS = (0, 1, MASK - 1, MASK)
STATUSES = (0, 1, 2, 3, 4, 0xffff, 0x10000, 0x7fffffff,
            0x80000000, 0x80000001, 0xfffffffe, 0xffffffff)
DOUBLE = ROOT / 'tests/fixtures/disk_init_paging_start_double.c'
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


def prediction(before, lengths, configuration, addresses, provider_status):
    """Compose the older architectural oracle with independent caller order."""
    assert tuple(map(len, before)) == SIZES and len(addresses) == 2
    startup, receipt = map(bytearray, before)
    controlled = configuration is not None
    if tuple(lengths) != SIZES:
        return MASK - 21, list(map(bytes, before)), [0] * 20 if controlled else None
    old_status = word(startup, STATUS)
    put(startup, COUNT, word(startup, COUNT) + 1)
    observed = None
    if controlled:
        status, payload = configuration
        assert 0 <= status <= 0xffffffff and 0 <= payload <= MASK
        base, receipt_address = addresses
        observed = [1, 0, word(startup, COUNT), old_status, 320, 24576, 32,
                    base, receipt_address, base + REQUEST, base + TABLES, receipt_address,
                    status, word(startup, REQUEST), word(startup, REQUEST + 312),
                    word(startup, TABLES), word(startup, TABLES + 24568),
                    word(receipt, 0), word(receipt, 24), word(startup, 48)]
        put(startup, TABLES, payload)
        put(startup, TABLES + 8192, 0x0123456789abcdef ^ status)
        put(startup, TABLES + 24568, 0xfedcba9876543210)
        put(receipt, 0, 0x8000000100000000 | status)
        put(receipt, 8, payload ^ MASK)
        put(receipt, 16, status ^ 0xf00dcafe12345678)
        put(receipt, 24, payload + status)
    else:
        status = provider_status
        assert status in (0, 2, 3, 4)
        if status == 0:
            request = bytes(startup[REQUEST:REQUEST + 320])
            tables, publication = architectural.published(
                request, bytes(startup[TABLES:TABLES + 24576]))
            architectural.assert_translations(request, tables)
            startup[TABLES:TABLES + 24576] = tables
            receipt[:] = publication
    put(startup, STATUS, status)
    return status, [bytes(startup), bytes(receipt)], observed


def load_function(path):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 2
    function.restype = C.c_uint64
    parsed = elf(path.read_bytes())
    section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def configure_observer(library):
    library.configure.argtypes = [C.c_void_p] * 2 + [C.c_uint32, C.c_uint64]
    library.configure.restype = None
    library.observations.argtypes = []
    library.observations.restype = C.c_void_p


def source_paths():
    paths = {Path(__file__).resolve(), DOUBLE, *native.source_paths(),
             Path(architectural.__file__).resolve(), architectural.ABI, architectural.SOURCE}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def verify_saved(path):
    """Replay complete saved roots and controls without native-call credit."""
    original = controlled = admitted = observed_imports = controls_count = 0
    original_shapes = controlled_shapes = 0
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
                before, row['lengths'], row['configuration'], row['addresses'],
                row['provider_status_expected'])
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
                controls_count += 1
                continue
            reached = int(tuple(row['lengths']) == SIZES)
            assert row['provider_calls_expected'] == reached
            if row['configuration'] is None:
                assert row['observations'] is None
                original += 1
                admitted += reached
                original_shapes += not reached
            else:
                assert row['observations'][0] == reached
                controlled += 1
                observed_imports += row['observations'][0]
                controlled_shapes += not reached
    return dict(original_graph_coordinator_calls=original,
                controlled_graph_coordinator_calls=controlled,
                original_provider_admitted_calls=admitted,
                observed_controlled_import_calls=observed_imports,
                original_graph_shape_refusals=original_shapes,
                controlled_graph_shape_refusals=controlled_shapes,
                compiled_control_calls=controls_count,
                complete_guarded_roots_replayed=True, native_calls_added=0)


def original_cases():
    """Bounded composition fixtures; the original provider's exhaustive suite remains."""
    low, high = architectural.POOL_START, architectural.POOL_END
    physical = [low + 8192 * i for i in range(6)]
    layouts = [
        [0x200000, 0x208000, *physical],
        [0x100000, 0x106000, *[low + 0x11000 + 12288 * i for i in range(6)]],
        [0x5d9000, 0x4e0000, *[high - (11 - 2 * i) * 4096 for i in range(6)]],
        [0x4e0000, 0x5dd000, *[low + 12288 * i for i in range(6)]],
        [0x400000, 0x420000, *reversed(physical)],
        [0x3f9000, 0x100000, *[low + 0x70000 + 4096 * i for i in range(6)]],
    ]
    result = []
    def add(name, request, tables, status=0, receipt=bytes(32)):
        assert (len(request), len(tables), len(receipt)) == (320, 24576, 32)
        result.append(dict(name=name, request=bytes(request), tables=bytes(tables),
                           receipt=bytes(receipt), status=status))
    rng = random.Random(0x5041474553544152)
    for index, layout in enumerate(layouts):
        request = architectural.request_for(layout)
        for mode in (0, 0x20, 0x40, 0x60):
            add(f'layout-{index}-ad-{mode}', request, architectural.bootstrap(layout[0], mode))
        add(f'layout-{index}-independent-ad', request, architectural.bootstrap(layout[0], rng=rng))
    contiguous = [*layouts[0][:2], *[low + i * 4096 for i in range(6)]]
    add('one-arena-minimum-metadata', architectural.request_for(contiguous, arena_count=1),
        architectural.bootstrap(contiguous[0]))
    add('maximum-arena-count', architectural.request_for(layouts[0], arena_count=32),
        architectural.bootstrap(layouts[0][0]))
    shortest = bytearray(architectural.request_for(layouts[1]))
    put(shortest, 16, 0x108000)
    add('both-fixed-extents-last-fit', shortest, architectural.bootstrap(layouts[1][0]))
    request = architectural.request_for(layouts[0])
    tables = architectural.bootstrap(layouts[0][0], rng=rng)
    bad_words = [
        (0, 2), (0, MASK), (8, 0x101000), (16, 0x100000), (16, 0x5df001), (16, 0x5e0000),
        (24, 0x5da000), (24, MASK - 4095), (56, 0x5de000), (56, 0x200000),
        (32, 1), (40, 1), (48, 1), (64, 0), (96, 104), (104, 33), (112, 5),
        (120, 1), (184, 0x611000), (192, low - 4096), (232, high), (240, 6), (312, 1),
    ]
    for offset, value in bad_words:
        changed = bytearray(request); put(changed, offset, value)
        add(f'bad-request-{offset}-{value}', changed, tables, 2)
    add('unpublished-claim', request[:64] + bytes(256), tables, 2)
    duplicate = bytearray(request); put(duplicate, 232, word(duplicate, 192))
    add('duplicate-first-last-physical', duplicate, tables, 2)
    dirty_tables = bytearray(tables); dirty_tables[-1] ^= 1
    dirty_receipt = b'\xa5' * 32
    malformed = bytearray(request); put(malformed, 0, 2)
    add('request-before-receipt-and-tables', malformed, dirty_tables, 2, dirty_receipt)
    for index in (0, 1, 256, 512, 513, 1024, 1027, 1535, 1536, 1552, 1556, 2048, 2560, 3071):
        changed = bytearray(tables); changed[index * 8] ^= 1
        add(f'bad-table-slot-{index}', request, changed, 3)
    for index in (0, 256, 512):
        changed = bytearray(tables); put(changed, index * 8, word(changed, index * 8) | 0x40)
        add(f'nonleaf-dirty-{index}', request, changed, 3)
    for index, bit in ((1, 0x20), (3071, 0x40)):
        changed = bytearray(tables); put(changed, index * 8, bit)
        add(f'absent-ad-{index}-{bit}', request, changed, 3)
    for index in (0, 31):
        receipt = bytearray(32); receipt[index] = 1
        add(f'dirty-receipt-byte-{index}', request, tables, 4, receipt)
    add('receipt-before-tables', request, dirty_tables, 4, dirty_receipt)
    final_tables, final_receipt = architectural.published(request, tables)
    add('receipt-replay', request, final_tables, 4, final_receipt)
    add('table-replay-with-cleared-receipt', request, final_tables, 3)
    assert len(result) == 83 and sum(row['status'] == 0 for row in result) == 33
    assert {row['status'] for row in result} == {0, 2, 3, 4}
    return result


def controls():
    widen = '  full_status:u64 = int.cast(status) {"mode":"wrap"}'
    return [
        ('accept-wrong-startup-size', 'startup_wanted:usize = const() {"value":184240}',
         'startup_wanted:usize = const() {"value":184241}', (184241, 32)),
        ('accept-wrong-receipt-size', 'receipt_wanted:usize = const() {"value":32}',
         'receipt_wanted:usize = const() {"value":33}', (184240, 33)),
        ('wrong-count-increment', 'one:u64 = const() {"value":1}',
         'one:u64 = const() {"value":2}', SIZES),
        ('reset-count', 'next:u64 = int.add.wrap(count,one)',
         'next:u64 = const() {"value":1}', SIZES),
        ('wrong-request-base', 'request_at:usize = const() {"value":57264}',
         'request_at:usize = const() {"value":57272}', SIZES),
        ('wrong-request-size', 'request_bytes:usize = const() {"value":320}',
         'request_bytes:usize = const() {"value":312}', SIZES),
        ('wrong-tables-base', 'tables_at:usize = const() {"value":126896}',
         'tables_at:usize = const() {"value":126888}', SIZES),
        ('wrong-tables-size', 'tables_bytes:usize = const() {"value":24576}',
         'tables_bytes:usize = const() {"value":24568}', SIZES),
        ('discard-provider-status', widen,
         '  full_status:u64 = const() {"value":0}', SIZES),
        ('sign-fill-upper-status', widen,
         '  low_status:u64 = int.cast(status) {"mode":"wrap"}\n' +
         '  upper:u64 = const() {"value":18446744069414584320}\n' +
         '  full_status:u64 = bit.or(low_status,upper)', SIZES),
        ('truncate-provider-status', widen,
         '  byte_status:u8 = int.cast(status) {"mode":"wrap"}\n' +
         '  full_status:u64 = int.cast(byte_status) {"mode":"wrap"}', SIZES),
        ('omit-status-publication',
         'stored:u32 = call(init_startup,status_at,full_status) {"function":"paging_start_write_word"}',
         'stored:u32 = const() {"value":0}', SIZES),
        ('discard-return-status', '  ret(full_status)',
         '  wrong_return:u64 = const() {"value":0}\n  ret(wrong_return)', SIZES),
        ('omit-count-publication',
         'counted:u32 = call(begin_startup,count_at,next) {"function":"paging_start_write_word"}',
         'counted:u32 = const() {"value":0}', SIZES),
        ('publish-status-too-early', '  jump initialize(begin_startup,begin_receipt)',
         '  early_at:usize = const() {"value":280}\n  early_status:u64 = const() {"value":0}\n' +
         '  early_stored:u32 = call(begin_startup,early_at,early_status) {"function":"paging_start_write_word"}\n' +
         '  jump initialize(begin_startup,begin_receipt)', SIZES),
        ('clear-table-before-provider',
         '  request:readbuf = borrow.read_range(init_startup,request_at,request_bytes)',
         '  clear_zero:u8 = const() {"value":0}\n' +
         '  _ = buffer.store(init_startup,tables_at,clear_zero)\n' +
         '  request:readbuf = borrow.read_range(init_startup,request_at,request_bytes)', SIZES),
        ('unowned-phase2-publication', '  jump initialize(begin_startup,begin_receipt)',
         '  phase_at:usize = const() {"value":48}\n  phase_two:u64 = const() {"value":2}\n' +
         '  phase_stored:u32 = call(begin_startup,phase_at,phase_two) {"function":"paging_start_write_word"}\n' +
         '  jump initialize(begin_startup,begin_receipt)', SIZES),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-paging-start-host.v1', status='FAIL',
                  output=str(output), runtime_qualified=False, guest_executions=0,
                  full_linux_acceptance='HOLD', hardware_tlb_qualified=False,
                  physical_ownership_qualified=False, attempted_original_calls=0,
                  attempted_controlled_calls=0, compiled_control_calls=0, cases=[])
    trace = None
    try:
        built = native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report'] = identity(args.native_report)
        report['original_provider_export'] = native.PROVIDER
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
            binding = native.text_bindings({native.EXPORT: caller}, destination)
            return dict(library=identity(destination), text_binding=binding)
        controlled_path = output / 'controlled-import.so'
        linked = link_control(built['caller'], controlled_path)
        report['controlled_library'] = linked
        report['controlled_import_kind'] = 'host-only C observer; no original-provider execution credit'
        original_library, original_function, reread_original = load_function(built['shared_library']['path'])
        double, controlled_function, reread_double = load_function(controlled_path)
        configure_observer(double)
        retained_libraries = [(original_library, reread_original), (double, reread_double)]
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        report['seed'] = identity(output / 'seed.bin')
        def initial(label, *, fixture=None, count=0, previous=MASK):
            data = hashlib.shake_256(seed + label.encode()).digest(sum(SIZES))
            startup, receipt = bytearray(data[:SIZES[0]]), bytearray(data[SIZES[0]:])
            if fixture is not None:
                startup[REQUEST:REQUEST + 320] = fixture['request']
                startup[TABLES:TABLES + 24576] = fixture['tables']
                receipt[:] = fixture['receipt']
            else:
                startup[TABLES] = 0x5a
            put(startup, 48, 0xa1a2a3a4a5a6a7a8)
            put(startup, COUNT, count)
            put(startup, STATUS, previous)
            return [bytes(startup), bytes(receipt)]
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb',
                              compresslevel=6, mtime=0)
        def journal(row):
            with (output / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, sort_keys=True) + '\n')
        def execute(label, before, *, lengths=SIZES, config=None, provider_status=0,
                    chosen=None, observer=None, expect_difference=False):
            roots = [Root(raw) for raw in before]
            addresses = [root.pointer for root in roots]
            ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner))
                            for root in roots)
            assert ranges[0][1] <= ranges[1][0]
            expected_status, expected, expected_observations = prediction(
                before, lengths, config, addresses, provider_status)
            call = original_function if config is None else controlled_function
            if chosen is not None:
                call = chosen
            observer = double if config is not None and observer is None else observer
            if config is not None:
                observer.configure(*addresses, *config)
            before_guarded = [root.owner.raw for root in roots]
            attempt = dict(name=label, lengths=list(lengths), configuration=config,
                           provider_status_expected=provider_status,
                           expected_result=expected_status, compiled_control=expect_difference)
            journal(dict(attempt, stage='before_call'))
            result = int(call(*(value for root, size in zip(roots, lengths, strict=True)
                                for value in (root.pointer, size))))
            after_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='returned', actual=result,
                         output_sha256=[sha(raw) for raw in after_guarded]))
            actual = [root.read() for root in roots]
            observations = (list(struct.unpack('<20Q', C.string_at(observer.observations(), 160)))
                            if config is not None else None)
            equal = result == expected_status and actual == expected and observations == expected_observations
            assert equal is not expect_difference, (label, result, expected_status,
                [i for i, (a, b) in enumerate(zip(actual, expected)) if a != b],
                observations, expected_observations)
            reached = int(tuple(lengths) == SIZES)
            row = dict(attempt, addresses=addresses, allocation_ranges=ranges, actual=result,
                       observations=observations, provider_calls_expected=reached,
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
            for offset, size in PRESERVED:
                assert actual[0][offset:offset + size] == before[0][offset:offset + size]
            if config is not None:
                assert observations[0] == reached and observations[1] == 0
            report['cases'].append(dict(name=label, result=result,
                provider='original-HIA' if config is None else 'controlled-C-import',
                provider_calls_expected=reached,
                provider_calls_observed=None if observations is None else observations[0],
                lengths=list(lengths), complete_root_bytes_compared=sum(SIZES),
                guard_bytes_compared=128))
            return actual

        fixtures = original_cases()
        for index, fixture in enumerate(fixtures):
            name = 'original-' + fixture['name']
            previous = (0, 0xfedcba9876543210)[(index // 4) % 2]
            before = initial(name, fixture=fixture, count=COUNTS[index % 4], previous=previous)
            report['attempted_original_calls'] += 1
            execute(name, before, provider_status=fixture['status'])
        for status in STATUSES:
            for count in COUNTS:
                for previous in (0, 0xfedcba9876543210):
                    name = f'controlled-{status}-{count}-{previous}'
                    before = initial(name, count=count, previous=previous)
                    payload = status ^ count ^ 0x123456789abcdef0
                    report['attempted_controlled_calls'] += 1
                    execute(name, before, config=(status, payload))
        bad_shapes = []
        for index, size in enumerate(SIZES):
            for bad in (0, size - 1, size + 1, MASK):
                lengths = list(SIZES)
                lengths[index] = bad
                bad_shapes.append(tuple(lengths))
        bad_shapes.extend(((0, 0), (184241, 33), (MASK, MASK)))
        assert len(set(bad_shapes)) == len(bad_shapes) == 11
        for lengths in bad_shapes:
            name = 'shape-' + '-'.join(map(str, lengths))
            before = initial('original-' + name, fixture=fixtures[0], count=MASK,
                             previous=0x1234567887654321)
            report['attempted_original_calls'] += 1
            execute('original-' + name, before, lengths=lengths)
            before = initial('controlled-' + name, count=MASK, previous=0x1234567887654321)
            report['attempted_controlled_calls'] += 1
            execute('controlled-' + name, before, lengths=lengths,
                    config=(0x80000001, 0x5a5a5a5a5a5a5a5a))
        production_calls = len(report['cases'])
        assert production_calls == 201
        assert report['attempted_original_calls'] == 94
        assert report['attempted_controlled_calls'] == 107
        report['compiled_controls'] = []
        source = native.SOURCE.read_bytes()
        for index, (label, old, new, lengths) in enumerate(controls()):
            old, new = old.encode(), new.encode()
            assert source.count(old) == 1 and old != new, label
            changed = source.replace(old, new, 1)
            directory = output / f'control-{index}'
            directory.mkdir()
            compiled = native.unified.strict.compile_twice(
                Path(built['compilers']['disjoint']['path']), directory, 'control', changed)
            assert compiled['abi'] == built['caller']['abi']
            linked_control = link_control(compiled, directory / 'control.so')
            library, function_control, reread_control = load_function(linked_control['library']['path'])
            configure_observer(library)
            retained_libraries.append((library, reread_control))
            before = initial('control-' + label, count=MASK, previous=0x1234567887654321)
            observed = execute(label, before, lengths=lengths,
                config=(0x80000001, 0x23456789abcdef01),
                chosen=function_control, observer=library, expect_difference=True)
            report['compiled_controls'].append(dict(observed, native=compiled, linked=linked_control,
                source_change=dict(before=old.decode(), after=new.decode())))
        trace.close()
        trace = None
        replay = verify_saved(output / 'calls.jsonl.gz')
        assert replay['original_graph_coordinator_calls'] == 94
        assert replay['controlled_graph_coordinator_calls'] == 107
        assert replay['original_provider_admitted_calls'] == 83
        assert replay['observed_controlled_import_calls'] == 96
        assert replay['original_graph_shape_refusals'] == replay['controlled_graph_shape_refusals'] == 11
        assert replay['compiled_control_calls'] == report['compiled_control_calls'] == len(controls()) == 17
        native.verify(built)
        assert identity(args.native_report) == report['native_report']
        assert identity(controlled_path) == linked['library']
        assert native.text_bindings({native.EXPORT: built['caller']}, controlled_path) == linked['text_binding']
        assert identity(double_object) == double_identity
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
        report.update(status='PASS', actual_coordinator_calls=201,
            original_graph_coordinator_calls=94, controlled_graph_coordinator_calls=107,
            original_provider_admitted_calls=83, observed_controlled_import_calls=96,
            original_graph_shape_refusals=11, controlled_graph_shape_refusals=11,
            original_provider_success_cases=33, original_provider_refusal_cases=50,
            compiled_normal_return_controls=17, total_native_coordinator_calls=218,
            complete_root_bytes_compared=sum(SIZES)*201, guard_bytes_compared=128*201,
            preserved_startup_intervals=[list(row) for row in PRESERVED],
            unchanged_startup_bytes_per_call=159648,
            earlier_phase2_preserved=True, request_bytes_preserved=320,
            independent_trace_readback=replay, trace=identity(output / 'calls.jsonl.gz'),
            attempts=identity(output / 'attempts.jsonl'), test_double_object=double_identity,
            controlled_provider_calls_not_credited_as_originals=True,
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiled_controls_not_added_to_production_call_count=True,
            complete_runtime_stack_physical_ownership_and_tlb_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if trace is not None:
            trace.close()
        native.write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'actual_coordinator_calls',
        'original_provider_admitted_calls', 'observed_controlled_import_calls',
        'compiled_normal_return_controls', 'total_native_coordinator_calls', 'guest_executions')}))


if __name__ == '__main__':
    main()
