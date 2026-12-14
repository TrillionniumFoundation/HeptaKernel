#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify descriptor-start sequencing with unchanged architectural construction.

The original HIA provider publishes IDT, TSS and GDT bytes in host buffers.
A separate C observer checks import-time ordering and arbitrary u32 statuses.
Neither mode executes LIDT/LTR or proves physical ownership or live activation.
"""
from __future__ import annotations

import argparse
import ast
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
    raise SystemExit('Descriptor-start tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_descriptor_start_build_support as native
import disk_init_descriptor_support as architectural
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
SIZES = (2128, 184320, 16)
TABLES, COUNT, STATUS = 151552, 0, 8
PRESERVED = ((72, 151480), (155752, 28568))
COUNTS = (0, 1, MASK - 1, MASK)
STATUSES = (0, 1, 2, 3, 4, 0xffff, 0x10000, 0x7fffffff,
            0x80000000, 0x80000001, 0xfffffffe, 0xffffffff)
DOUBLE = ROOT / 'tests/fixtures/disk_init_descriptor_start_double.c'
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
    """Compose architectural descriptor bytes with independent caller ordering."""
    assert tuple(map(len, before)) == SIZES and len(addresses) == 3
    query, startup, observation = map(bytearray, before)
    controlled = configuration is not None
    if tuple(lengths) != SIZES:
        return MASK - 21, list(map(bytes, before)), [0] * 20 if controlled else None
    old_status = word(observation, STATUS)
    put(observation, COUNT, word(observation, COUNT) + 1)
    observed = None
    if controlled:
        status, payload = configuration
        assert 0 <= status <= 0xffffffff and 0 <= payload <= MASK
        request_address, base, observation_address = addresses
        observed = [1, 0, word(observation, COUNT), old_status, 2128, 4200, 72,
                    request_address, base, observation_address,
                    request_address, base + TABLES, base,
                    status, word(query, 0), word(query, 2120),
                    word(startup, TABLES), word(startup, TABLES + 4192),
                    word(startup, 0), word(startup, 64)]
        put(startup, TABLES, payload)
        put(startup, TABLES + 4096, 0x0123456789abcdef ^ status)
        put(startup, TABLES + 4192, 0xfedcba9876543210)
        put(startup, 0, 0x8000000100000000 | status)
        put(startup, 32, payload ^ MASK)
        put(startup, 64, payload + status)
    else:
        status = provider_status
        assert status in (0, 2, 3, 4)
        if status == 0:
            unchanged_query, tables, gdt = architectural.expected_roots(
                bytes(query), bytes(startup[:72]))
            assert unchanged_query == query
            architectural.assert_descriptor_fields(unchanged_query, tables, gdt)
            startup[TABLES:TABLES + 4200] = tables
            startup[:72] = gdt
    put(observation, STATUS, status)
    return status, [bytes(query), bytes(startup), bytes(observation)], observed


def load_function(path):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 3
    function.restype = C.c_uint64
    parsed = elf(path.read_bytes())
    section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def configure_observer(library):
    library.configure.argtypes = [C.c_void_p] * 3 + [C.c_uint32, C.c_uint64]
    library.configure.restype = None
    library.observations.argtypes = []
    library.observations.restype = C.c_void_p


def source_paths():
    """Retain the canonical static local import closure, not ambient modules."""
    paths = {Path(__file__).resolve(), DOUBLE, *native.source_paths(),
             Path(architectural.__file__).resolve()}
    pending, seen = [Path(__file__).resolve(), Path(architectural.__file__).resolve()], set()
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
    """Replay exact seeded fixtures, complete roots and controls without new calls."""
    path = Path(path)
    seed = path.with_name('seed.bin').read_bytes()
    assert len(seed) == 32
    planned = {row['name']: row for row in planned_cases(seed)}
    variants = {}
    for label, _, _, lengths in controls():
        assert label not in planned and label not in variants
        variants[label] = dict(name=label, lengths=lengths,
            configuration=(0x80000001, 0x23456789abcdef01), provider_status=0,
            before=seeded_roots(seed, 'control-' + label, count=MASK,
                previous=0x1234567887654321))
    original = controlled = admitted = observed_imports = controls_count = 0
    original_shapes = controlled_shapes = 0
    seen = set()
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            name = row['name']; assert name not in seen; seen.add(name)
            is_control = row['compiled_control']
            case = variants[name] if is_control else planned[name]
            assert tuple(row['lengths']) == tuple(case['lengths'])
            configured = case['configuration']
            assert row['configuration'] == (None if configured is None else list(configured))
            assert row['provider_status_expected'] == case['provider_status']
            before_guarded = [bytes.fromhex(value) for value in row['before_guarded_hex']]
            after_guarded = [bytes.fromhex(value) for value in row['after_guarded_hex']]
            assert len(before_guarded) == len(after_guarded) == 3
            for raw, size in zip(before_guarded + after_guarded, SIZES * 2, strict=True):
                assert len(raw) == size + 64
                assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
            before = [raw[32:-32] for raw in before_guarded]
            assert before == case['before']
            expected_status, expected, expected_observations = prediction(
                before, row['lengths'], row['configuration'], row['addresses'],
                row['provider_status_expected'])
            assert row['expected_result'] == expected_status
            ranges = row['allocation_ranges']
            assert len(ranges) == 3 and ranges == sorted(ranges)
            assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
            assert sorted((address - 32, address + size + 32)
                          for address, size in zip(row['addresses'], SIZES, strict=True)) == [
                              tuple(interval) for interval in ranges]
            equal = (row['actual'] == expected_status and
                     after_guarded == [Root.guarded(raw) for raw in expected] and
                     row['observations'] == expected_observations)
            assert equal is not is_control
            if is_control:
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
    assert seen == set(planned) | set(variants)
    return dict(original_graph_coordinator_calls=original,
                controlled_graph_coordinator_calls=controlled,
                original_provider_admitted_calls=admitted,
                observed_controlled_import_calls=observed_imports,
                original_graph_shape_refusals=original_shapes,
                controlled_graph_shape_refusals=controlled_shapes,
                compiled_control_calls=controls_count,
                exact_seeded_input_inventory_replayed=True,
                complete_guarded_roots_replayed=True, native_calls_added=0)


def original_cases():
    """Composition fixtures; the unchanged provider retains its exhaustive suite."""
    layouts = [
        (0x200000, 0x210000, 0x220000, 0x280000),
        (0x100000, 0x101000, 0x103000, 0x120000),
        (0x108000, 0x106000, 0x102000, 0x200000),
        (0x400000, 0x410000, 0x420000, 0x480000),
        (0x5defb0, 0x510000, 0x520000, 0x540000),
        (0x200000, 0x5dd000, 0x220000, 0x280000),
        (0x200000, 0x210000, 0x5db000, 0x280000),
        (0x200000, 0x210000, 0x220000, 0x59f000),
    ]
    result = []
    def add(name, query, *, tables=bytes(4200), gdt=None, status=0):
        gdt = architectural.bootstrap_gdt() if gdt is None else gdt
        assert (len(query), len(tables), len(gdt)) == (2128, 4200, 72)
        result.append(dict(name=name, query=bytes(query), tables=bytes(tables),
                           gdt=bytes(gdt), status=status))
    targets = [0x100000, 0x5defff] + [0x101000 + i * 17 for i in range(254)]
    for index, (gdt, idt, fault, irq) in enumerate(layouts):
        for accessed in (range(8) if index == 0 else (index,)):
            add(f'layout-{index}-accessed-{accessed}',
                architectural.request(gdt, idt, fault, targets, irq_stack=irq),
                gdt=architectural.bootstrap_gdt(accessed))
    add('declared-image-exact-irq-end',
        architectural.request(0x100000, 0x101000, 0x103000,
            image_end=0x160000, irq_stack=0x120000),
        gdt=architectural.bootstrap_gdt(7))
    query = architectural.request()
    bad_fields = [
        (0, 0), (0, 1), (0, 3), (0, MASK),
        (8, 0), (8, 0x101000),
        (16, 0x100000), (16, 0x5df001), (16, 0x5e0000), (16, 0x200000),
        (24, 0x200001), (24, 0x5df000), (24, MASK - 71),
        (32, 0x210001), (32, 0x5de000),
        (40, 0x210000), (40, 0x211001),
        (48, 0x220001), (48, 0x5db010), (56, 0x224001),
        (64, 0x280001), (64, 0x59f010), (72, 0x2c0001),
    ]
    for offset, value in bad_fields:
        changed = bytearray(query); put(changed, offset, value)
        add(f'bad-request-{offset}-{value}', changed, status=2)
    overlaps = [
        dict(gdt=0x210000), dict(gdt=0x220000), dict(idt=0x220000),
        dict(stack=0x280000), dict(irq_stack=0x200000),
    ]
    for index, layout in enumerate(overlaps):
        add(f'physical-overlap-{index}', architectural.request(**layout), status=2)
    dirty_tables = bytearray(4200); dirty_tables[-1] = 1
    dirty_gdt = bytearray(architectural.bootstrap_gdt()); dirty_gdt[0] = 1
    malformed = bytearray(query); put(malformed, 0, 1); put(malformed, 80, 0)
    add('request-before-target-and-dirty-state', malformed,
        tables=dirty_tables, gdt=dirty_gdt, status=2)
    for index in (0, 31, 32, 33, 255):
        for target in (0, 0x5df000):
            changed = bytearray(query); put(changed, 80 + index * 8, target)
            add(f'bad-target-{index}-{target}', changed, status=4)
    changed = bytearray(query); put(changed, 2120, 1 << 47)
    add('noncanonical-last-target', changed, status=4)
    changed = bytearray(query); put(changed, 80 + 32 * 8, 0)
    add('target-before-dirty-idt-tss-gdt', changed,
        tables=dirty_tables, gdt=dirty_gdt, status=4)
    for index in (0, 15, 511, 512, 4095, 4096, 4132, 4199):
        changed = bytearray(4200); changed[index] = 1
        add(f'dirty-idt-tss-byte-{index}', query, tables=changed, status=3)
    for index in (0, 8, 16, 24, 32, 40, 48, 56, 64):
        changed = bytearray(architectural.bootstrap_gdt()); changed[index] ^= 1
        add(f'dirty-gdt-byte-{index}', query, gdt=changed, status=3)
    _, published_tables, published_gdt = architectural.expected_roots(
        query, architectural.bootstrap_gdt(7))
    add('published-state-replay', query, tables=published_tables, gdt=published_gdt, status=3)
    add('gdt-replay-with-cleared-idt-tss', query, gdt=published_gdt, status=3)
    add('idt-tss-replay-with-original-gdt', query, tables=published_tables, status=3)
    assert len(result) == 77 and sum(row['status'] == 0 for row in result) == 16
    assert {row['status'] for row in result} == {0, 2, 3, 4}
    assert len({row['name'] for row in result}) == len(result)
    return result


def seeded_roots(seed, label, *, fixture=None, count=0, previous=MASK):
    data = hashlib.shake_256(seed + label.encode()).digest(sum(SIZES))
    query = bytearray(data[:SIZES[0]])
    startup = bytearray(data[SIZES[0]:SIZES[0] + SIZES[1]])
    observation = bytearray(data[-SIZES[2]:])
    if fixture is not None:
        query[:] = fixture['query']
        startup[TABLES:TABLES + 4200] = fixture['tables']
        startup[:72] = fixture['gdt']
    else:
        startup[TABLES] = 0x5a
        startup[0] = 0x6b
    startup[80] = 0x7c
    put(observation, COUNT, count)
    put(observation, STATUS, previous)
    return [bytes(query), bytes(startup), bytes(observation)]


def shape_cases():
    cases = []
    for index, size in enumerate(SIZES):
        for bad in (0, size - 1, size + 1, MASK):
            lengths = list(SIZES); lengths[index] = bad
            cases.append(tuple(lengths))
    cases.extend(((0, 0, 0), tuple(size + 1 for size in SIZES), (MASK, MASK, MASK)))
    assert len(set(cases)) == len(cases) == 15
    return cases


def planned_cases(seed):
    """Freeze fixture identity and exact input roots independently of execution."""
    cases, fixtures = [], original_cases()
    for index, fixture in enumerate(fixtures):
        name = 'original-' + fixture['name']
        previous = (0, 0xfedcba9876543210)[(index // 4) % 2]
        cases.append(dict(name=name, lengths=SIZES, configuration=None,
            provider_status=fixture['status'],
            before=seeded_roots(seed, name, fixture=fixture,
                count=COUNTS[index % 4], previous=previous)))
    for status in STATUSES:
        for count in COUNTS:
            for previous in (0, 0xfedcba9876543210):
                name = f'controlled-{status}-{count}-{previous}'
                payload = status ^ count ^ 0x123456789abcdef0
                cases.append(dict(name=name, lengths=SIZES,
                    configuration=(status, payload), provider_status=0,
                    before=seeded_roots(seed, name, count=count, previous=previous)))
    for lengths in shape_cases():
        label = 'shape-' + '-'.join(map(str, lengths))
        for controlled in (False, True):
            name = ('controlled-' if controlled else 'original-') + label
            cases.append(dict(name=name, lengths=lengths, provider_status=0,
                configuration=(0x80000001, 0x5a5a5a5a5a5a5a5a) if controlled else None,
                before=seeded_roots(seed, name, fixture=None if controlled else fixtures[0],
                    count=MASK, previous=0x1234567887654321)))
    assert len(cases) == len({row['name'] for row in cases}) == 203
    return cases


def controls():
    widen = '  full_status:u64 = int.cast(status) {"mode":"wrap"}'
    transition = '  jump initialize(begin_request,begin_startup,begin_observation)'
    return [
        ('accept-wrong-request-size', 'request_wanted:usize = const() {"value":2128}',
         'request_wanted:usize = const() {"value":2129}', (2129, 184320, 16)),
        ('accept-wrong-startup-size', 'startup_wanted:usize = const() {"value":184320}',
         'startup_wanted:usize = const() {"value":184321}', (2128, 184321, 16)),
        ('accept-wrong-observation-size', 'observation_wanted:usize = const() {"value":16}',
         'observation_wanted:usize = const() {"value":17}', (2128, 184320, 17)),
        ('wrong-count-increment', 'one:u64 = const() {"value":1}',
         'one:u64 = const() {"value":2}', SIZES),
        ('reset-count', 'next:u64 = int.add.wrap(count,one)',
         'next:u64 = const() {"value":1}', SIZES),
        ('wrong-tables-base', 'tables_at:usize = const() {"value":151552}',
         'tables_at:usize = const() {"value":151544}', SIZES),
        ('wrong-tables-size', 'tables_bytes:usize = const() {"value":4200}',
         'tables_bytes:usize = const() {"value":4192}', SIZES),
        ('wrong-gdt-base', 'gdt_at:usize = const() {"value":0}',
         'gdt_at:usize = const() {"value":8}', SIZES),
        ('wrong-gdt-size', 'gdt_bytes:usize = const() {"value":72}',
         'gdt_bytes:usize = const() {"value":64}', SIZES),
        ('discard-provider-status', widen, '  full_status:u64 = const() {"value":0}', SIZES),
        ('sign-fill-upper-status', widen,
         '  low_status:u64 = int.cast(status) {"mode":"wrap"}\n' +
         '  upper:u64 = const() {"value":18446744069414584320}\n' +
         '  full_status:u64 = bit.or(low_status,upper)', SIZES),
        ('truncate-provider-status', widen,
         '  byte_status:u8 = int.cast(status) {"mode":"wrap"}\n' +
         '  full_status:u64 = int.cast(byte_status) {"mode":"wrap"}', SIZES),
        ('omit-status-publication',
         'stored:u32 = call(init_observation,status_at,full_status) {"function":"descriptor_start_write_word"}',
         'stored:u32 = const() {"value":0}', SIZES),
        ('discard-return-status', '  ret(full_status)',
         '  wrong_return:u64 = const() {"value":0}\n  ret(wrong_return)', SIZES),
        ('omit-count-publication',
         'counted:u32 = call(begin_observation,count_at,next) {"function":"descriptor_start_write_word"}',
         'counted:u32 = const() {"value":0}', SIZES),
        ('publish-status-too-early', transition,
         '  early_at:usize = const() {"value":8}\n  early_status:u64 = const() {"value":0}\n' +
         '  early_stored:u32 = call(begin_observation,early_at,early_status) {"function":"descriptor_start_write_word"}\n' +
         transition, SIZES),
        ('clear-idt-before-provider',
         '  tables:mutbuf = borrow.mut_range(init_startup,tables_at,tables_bytes)',
         '  clear_zero:u8 = const() {"value":0}\n' +
         '  _ = buffer.store(init_startup,tables_at,clear_zero)\n' +
         '  tables:mutbuf = borrow.mut_range(init_startup,tables_at,tables_bytes)', SIZES),
        ('clear-gdt-before-provider',
         '  tables:mutbuf = borrow.mut_range(init_startup,tables_at,tables_bytes)',
         '  clear_zero:u8 = const() {"value":0}\n' +
         '  _ = buffer.store(init_startup,gdt_at,clear_zero)\n' +
         '  tables:mutbuf = borrow.mut_range(init_startup,tables_at,tables_bytes)', SIZES),
        ('write-preserved-boot-request', transition,
         '  unowned_at:usize = const() {"value":80}\n  unowned_zero:u8 = const() {"value":0}\n' +
         '  _ = buffer.store(begin_startup,unowned_at,unowned_zero)\n' + transition, SIZES),
        ('publish-status-over-count', 'status_at:usize = const() {"value":8}',
         'status_at:usize = const() {"value":0}', SIZES),
        ('increment-old-status-instead-of-count', 'count_at:usize = const() {"value":0}',
         'count_at:usize = const() {"value":8}', SIZES),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-descriptor-start-host.v1', status='FAIL',
                  output=str(output), runtime_qualified=False, guest_executions=0,
                  full_linux_acceptance='HOLD', privileged_activation_qualified=False,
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
            return seeded_roots(seed, label, fixture=fixture, count=count, previous=previous)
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
            assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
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
            assert actual[0] == before[0]
            for offset, size in PRESERVED:
                assert actual[1][offset:offset + size] == before[1][offset:offset + size]
            if config is not None:
                assert observations[0] == reached and observations[1] == 0
            report['cases'].append(dict(name=label, result=result,
                provider='original-HIA' if config is None else 'controlled-C-import',
                provider_calls_expected=reached,
                provider_calls_observed=None if observations is None else observations[0],
                lengths=list(lengths), complete_root_bytes_compared=sum(SIZES),
                guard_bytes_compared=192))
            return actual

        for case in planned_cases(seed):
            controlled = case['configuration'] is not None
            report['attempted_controlled_calls' if controlled else 'attempted_original_calls'] += 1
            execute(case['name'], case['before'], lengths=case['lengths'],
                config=case['configuration'], provider_status=case['provider_status'])
        production_calls = len(report['cases'])
        assert production_calls == 203
        assert report['attempted_original_calls'] == 92
        assert report['attempted_controlled_calls'] == 111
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
        assert replay['original_graph_coordinator_calls'] == 92
        assert replay['controlled_graph_coordinator_calls'] == 111
        assert replay['original_provider_admitted_calls'] == 77
        assert replay['observed_controlled_import_calls'] == 96
        assert replay['original_graph_shape_refusals'] == replay['controlled_graph_shape_refusals'] == 15
        assert replay['compiled_control_calls'] == report['compiled_control_calls'] == len(controls()) == 21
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
        report.update(status='PASS', actual_coordinator_calls=203,
            original_graph_coordinator_calls=92, controlled_graph_coordinator_calls=111,
            original_provider_admitted_calls=77, observed_controlled_import_calls=96,
            original_graph_shape_refusals=15, controlled_graph_shape_refusals=15,
            original_provider_success_cases=16, original_provider_refusal_cases=61,
            compiled_normal_return_controls=21, total_native_coordinator_calls=224,
            complete_root_bytes_per_call=sum(SIZES), guard_bytes_per_call=192,
            complete_root_bytes_compared=sum(SIZES)*203, guard_bytes_compared=192*203,
            preserved_startup_intervals=[list(row) for row in PRESERVED],
            unchanged_startup_bytes_per_call=180048,
            request_bytes_preserved=2128, allowed_bootstrap_accessed_forms=8,
            independent_trace_readback=replay, trace=identity(output / 'calls.jsonl.gz'),
            attempts=identity(output / 'attempts.jsonl'), test_double_object=double_identity,
            controlled_provider_calls_not_credited_as_originals=True,
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiled_controls_not_added_to_production_call_count=True,
            complete_runtime_stack_physical_ownership_and_activation_qualification_pending=True)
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
