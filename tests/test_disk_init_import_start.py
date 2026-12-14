#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify import-start over fresh ext2 images and a separate full-u64 observer.

All fixtures are authored after native code is frozen. Expected imported state
comes from debugfs payloads and the existing independent VFS model. This host
campaign does not establish device I/O, physical ownership or syscall entry.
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
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_import_start_build_support as native
import ext2_vfs_fixture_support as fixtures
import ext2_vfs_host_support as model
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
SIZES = (4194304, 107, 184240)
PHASE, COUNT, STATE, STATE_BYTES = 48, 88, 74128, 9024
PRESERVED = ((0, 48), (56, 32), (96, 74032), (83152, 101088))
COUNTS = (0, 1, MASK - 1, MASK)
PHASES = (0, 0xfedcba9876543210)
STATUSES = (0, 1, 2, 3, 4, 1 << 31, 1 << 32, (1 << 32) + 5,
            1 << 63, (1 << 63) + (1 << 32) + 7, MASK - 21, MASK)
DOUBLE = ROOT / 'tests/fixtures/disk_init_import_start_double.c'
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


class BlobStore:
    """Keep each complete byte string once; traces retain exact content hashes."""
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir()
        self.rows = {}
        self.cache = {}

    def add(self, raw):
        raw = bytes(raw)
        digest = sha(raw)
        if digest not in self.rows:
            path = self.directory / (digest + '.bin.gz')
            with gzip.GzipFile(filename=str(path), mode='wb', compresslevel=6, mtime=0) as stream:
                stream.write(raw)
            self.rows[digest] = dict(raw_bytes=len(raw), raw_sha256=digest, compressed=identity(path))
            (self.directory / 'index.json').write_text(json.dumps(self.rows, indent=2, sort_keys=True) + '\n')
        else:
            assert self.rows[digest]['raw_bytes'] == len(raw)
        return digest

    def read(self, digest):
        if digest not in self.cache:
            row = self.rows[digest]
            assert row['raw_sha256'] == digest
            path = Path(row['compressed']['path'])
            assert path == self.directory / (digest + '.bin.gz')
            assert identity(path) == row['compressed']
            with gzip.open(path, 'rb') as stream:
                raw = stream.read()
            assert len(raw) == row['raw_bytes'] and sha(raw) == digest
            self.cache[digest] = raw
        return self.cache[digest]

    def verify(self):
        assert json.loads((self.directory / 'index.json').read_bytes()) == self.rows
        for digest, row in self.rows.items():
            assert identity(row['compressed']['path']) == row['compressed']
            self.read(digest)
        return dict(blobs=len(self.rows), raw_unique_bytes=sum(r['raw_bytes'] for r in self.rows.values()),
                    compressed_bytes=sum(r['compressed']['bytes'] for r in self.rows.values()),
                    index=identity(self.directory / 'index.json'), every_blob_reread=True)


def prediction(before, lengths, configuration, addresses, provider_status, payloads):
    assert tuple(map(len, before)) == SIZES and len(addresses) == 3
    image, request, startup_raw = before
    startup = bytearray(startup_raw)
    controlled = configuration is not None
    if tuple(lengths) != SIZES:
        return MASK - 21, list(before), [0] * 22 if controlled else None
    prior_phase, prior_count = word(startup, PHASE), word(startup, COUNT)
    put(startup, PHASE, 4)
    put(startup, COUNT, prior_count + 1)
    observed = None
    if controlled:
        status, payload = configuration
        assert 0 <= status <= MASK and 0 <= payload <= MASK
        image_address, request_address, startup_address = addresses
        observed = [1, 0, 4, word(startup, COUNT), *SIZES[:2], STATE_BYTES,
                    image_address, request_address, startup_address, startup_address + STATE,
                    status, word(image, 0), word(image, SIZES[0] - 8),
                    word(request, 0), word(request, SIZES[1] - 8),
                    word(startup, STATE), word(startup, STATE + 128),
                    word(startup, STATE + STATE_BYTES - 8), word(startup, 96),
                    prior_phase, prior_count]
        put(startup, STATE, payload)
        put(startup, STATE + 128, MASK ^ status)
        put(startup, STATE + STATE_BYTES - 8, payload + status)
    else:
        status = provider_status
        assert status in (0, MASK - 15, MASK - 21, MASK - 1)
        if status == 0:
            assert payloads is not None and len(payloads) == 2
            imported = model.imported_state(*payloads)
            assert len(imported) == STATE_BYTES
            startup[STATE:STATE + STATE_BYTES] = imported
    return status, [image, request, bytes(startup)], observed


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
    library.configure.argtypes = [C.c_void_p] * 3 + [C.c_uint64, C.c_uint64]
    library.configure.restype = None
    library.observations.argtypes = []
    library.observations.restype = C.c_void_p


def source_paths():
    paths = {Path(__file__).resolve(), DOUBLE, *native.source_paths(),
             Path(fixtures.__file__).resolve(), Path(fixtures.base.__file__).resolve(),
             Path(model.__file__).resolve()}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def verify_saved(path, blobs):
    original = controlled = admitted = observed_imports = controls_count = 0
    original_shapes = controlled_shapes = 0
    blob_verification = blobs.verify()
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            before_guarded = [blobs.read(value) for value in row['before_guarded_blobs']]
            after_guarded = [blobs.read(value) for value in row['after_guarded_blobs']]
            assert len(before_guarded) == len(after_guarded) == 3
            for raw, size in zip(before_guarded + after_guarded, SIZES * 2, strict=True):
                assert len(raw) == size + 64
                assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
            before = [raw[32:-32] for raw in before_guarded]
            payloads = None if row['payload_blobs'] is None else [blobs.read(x) for x in row['payload_blobs']]
            expected_status, expected, expected_observations = prediction(
                before, row['lengths'], row['configuration'], row['addresses'],
                row['provider_status_expected'], payloads)
            ranges = row['allocation_ranges']
            assert len(ranges) == 3 and ranges == sorted(ranges)
            assert all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:]))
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
                complete_guarded_roots_replayed=True, blob_verification=blob_verification,
                native_calls_added=0)


def controls():
    phase_call = '  phased:u32 = call(begin_startup,phase_at,phase) {"function":"import_start_write_word"}'
    count_call = '  counted:u32 = call(begin_startup,count_at,next) {"function":"import_start_write_word"}'
    borrow = '  state:mutbuf = borrow.mut_range(import_startup,state_at,state_bytes)'
    end = '  _ = loan.end(state)'
    def one(name, old, new, lengths=SIZES):
        return dict(name=name, changes=[(old, new)], lengths=lengths)
    rows = [
        one('accept-wrong-image-size', 'image_wanted:usize = const() {"value":4194304}',
            'image_wanted:usize = const() {"value":4194305}', (4194305, 107, 184240)),
        one('accept-wrong-request-size', 'request_wanted:usize = const() {"value":107}',
            'request_wanted:usize = const() {"value":108}', (4194304, 108, 184240)),
        one('accept-wrong-startup-size', 'startup_wanted:usize = const() {"value":184240}',
            'startup_wanted:usize = const() {"value":184241}', (4194304, 107, 184241)),
        one('wrong-phase', 'phase:u64 = const() {"value":4}',
            'phase:u64 = const() {"value":3}'),
        one('omit-phase', phase_call, '  phased:u32 = const() {"value":0}'),
        dict(name='phase-after-provider', lengths=SIZES, changes=[
            (phase_call, '  phased:u32 = const() {"value":0}'),
            (end, end + '\n  late_phase_at:usize = const() {"value":48}\n' +
             '  late_phase:u64 = const() {"value":4}\n' +
             '  late_phased:u32 = call(import_startup,late_phase_at,late_phase) {"function":"import_start_write_word"}')]),
        one('wrong-count-increment', 'one:u64 = const() {"value":1}',
            'one:u64 = const() {"value":2}'),
        one('reset-count', 'next:u64 = int.add.wrap(count,one)',
            'next:u64 = const() {"value":1}'),
        one('omit-count', count_call, '  counted:u32 = const() {"value":0}'),
        dict(name='count-after-provider', lengths=SIZES, changes=[
            (count_call, '  counted:u32 = const() {"value":0}'),
            (end, end + '\n  late_count_at:usize = const() {"value":88}\n' +
             '  late_count:u64 = call(import_startup,late_count_at) {"function":"import_start_read_word"}\n' +
             '  late_one:u64 = const() {"value":1}\n' +
             '  late_next:u64 = int.add.wrap(late_count,late_one)\n' +
             '  late_counted:u32 = call(import_startup,late_count_at,late_next) {"function":"import_start_write_word"}')]),
        one('wrong-state-base', 'state_at:usize = const() {"value":74128}',
            'state_at:usize = const() {"value":74136}'),
        one('wrong-state-size', 'state_bytes:usize = const() {"value":9024}',
            'state_bytes:usize = const() {"value":9016}'),
        one('discard-return-status', '  ret(status)',
            '  wrong_return:u64 = const() {"value":0}\n  ret(wrong_return)'),
        one('truncate-return-status', '  ret(status)',
            '  narrow:u32 = int.cast(status) {"mode":"wrap"}\n' +
            '  truncated:u64 = int.cast(narrow) {"mode":"wrap"}\n  ret(truncated)'),
        one('clear-state-before-provider', borrow,
            '  clear_zero:u8 = const() {"value":0}\n' +
            '  _ = buffer.store(import_startup,state_at,clear_zero)\n' + borrow),
        dict(name='rollback-first-provider-word', lengths=SIZES, changes=[
            (borrow, '  state_before:u64 = call(import_startup,state_at) {"function":"import_start_read_word"}\n' + borrow),
            (end, end + '\n  rolled_back:u32 = call(import_startup,state_at,state_before) {"function":"import_start_write_word"}')]),
        one('unowned-status-publication', end, end +
            '\n  unowned_at:usize = const() {"value":96}\n' +
            '  unowned_status:u32 = call(import_startup,unowned_at,status) {"function":"import_start_write_word"}'),
        one('wrong-count-offset', 'count_at:usize = const() {"value":88}',
            'count_at:usize = const() {"value":96}'),
    ]
    assert len(rows) == 18
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-import-start-host.v1', status='FAIL',
        output=str(output), runtime_qualified=False, guest_executions=0,
        full_linux_acceptance='HOLD', actual_device_io=False, host_mounts=0,
        readonly_mount_established=False, attempted_original_calls=0,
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
        compiled_controls = []
        source = native.SOURCE.read_bytes()
        report['compiled_controls'] = []
        for index, control in enumerate(controls()):
            changed = source
            for old, new in control['changes']:
                old, new = old.encode(), new.encode()
                assert changed.count(old) == 1 and old != new, control['name']
                changed = changed.replace(old, new, 1)
            directory = output / f'control-{index}'
            directory.mkdir()
            compiled = native.unified.strict.compile_twice(
                Path(built['compilers']['disjoint']['path']), directory, 'control', changed)
            assert compiled['abi'] == built['caller']['abi']
            bound = link_control(compiled, directory / 'control.so')
            library, function, reread = load_function(bound['library']['path'])
            configure_observer(library)
            retained_libraries.append((library, reread))
            row = dict(name=control['name'], lengths=list(control['lengths']),
                       source_changes=[dict(before=a, after=b) for a, b in control['changes']],
                       native=compiled, linked=bound)
            report['compiled_controls'].append(row)
            compiled_controls.append((control, row, library, function))
        assert len(compiled_controls) == 18
        frozen_time = time.monotonic_ns()
        report['native_frozen_monotonic_ns'] = frozen_time
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        report['seed'] = identity(output / 'seed.bin')
        blobs = BlobStore(output / 'root-blobs')
        manifests, fixture_inputs, geometries = [], {}, []
        for block_size, inode_size, block_count in ((1024, 128, 4096), (4096, 256, 1024)):
            directory = output / f'ext2-{block_size}-i{inode_size}'
            manifest = fixtures.generate_image(directory, block_size, inode_size, 1,
                frozen_monotonic_ns=frozen_time, block_count=block_count)
            assert manifest['created_monotonic_ns'] > frozen_time
            assert manifest['vfs_authored_monotonic_ns'] > frozen_time
            assert manifest['independent_dump_verified'] is True
            image = Path(manifest['image']).read_bytes()
            assert len(image) == SIZES[0] and sha(image) == manifest['image_sha256']
            payloads = [Path(manifest['files'][name]['payload_path']).read_bytes()
                        for name in ('/vfs/alpha.bin', '/vfs/beta.bin')]
            assert list(map(len, payloads)) == [4096, 3073]
            for name, payload in zip(('/vfs/alpha.bin', '/vfs/beta.bin'), payloads, strict=True):
                assert sha(payload) == manifest['files'][name]['sha256']
            for path in sorted(directory.rglob('*')):
                if path.is_file():
                    fixture_inputs[str(path)] = identity(path)
            manifests.append(dict(manifest=identity(directory / 'manifest.json'), data=manifest))
            geometries.append(dict(block_size=block_size, inode_size=inode_size,
                                   image=image, payloads=payloads))
        report['fixtures'] = manifests
        report['fixture_files'] = fixture_inputs
        default_request = model.import_request('/vfs/alpha.bin', '/vfs/beta.bin')
        reverse_request = model.import_request('/vfs/beta.bin', '/vfs/alpha.bin')
        assert len(default_request) == len(reverse_request) == SIZES[1]
        garbage_image = b'\xa5' * SIZES[0]
        def initial(label, image, request, *, state=None, count=0, phase=0):
            assert len(image) == SIZES[0] and len(request) == SIZES[1]
            startup = bytearray(hashlib.shake_256(seed + label.encode()).digest(SIZES[2]))
            if state is None:
                startup[STATE] = 0x5a
            else:
                assert len(state) == STATE_BYTES
                startup[STATE:STATE + STATE_BYTES] = state
            put(startup, PHASE, phase)
            put(startup, COUNT, count)
            put(startup, 96, 0x1938576a4bcdef02)
            return [image, request, bytes(startup)]
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb',
                              compresslevel=6, mtime=0)
        def journal(row):
            with (output / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, sort_keys=True) + '\n')
        def execute(label, before, *, lengths=SIZES, config=None, provider_status=0,
                    payloads=None, chosen=None, observer=None, expect_difference=False):
            roots = [Root(raw) for raw in before]
            addresses = [root.pointer for root in roots]
            ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner))
                            for root in roots)
            assert all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:]))
            expected_status, expected, expected_observations = prediction(
                before, lengths, config, addresses, provider_status, payloads)
            call = original_function if config is None else controlled_function
            if chosen is not None:
                call = chosen
            observer = double if config is not None and observer is None else observer
            if config is not None:
                observer.configure(*addresses, *config)
            before_guarded = [root.owner.raw for root in roots]
            before_blobs = [blobs.add(raw) for raw in before_guarded]
            payload_blobs = None if payloads is None else [blobs.add(raw) for raw in payloads]
            attempt = dict(name=label, lengths=list(lengths), configuration=config,
                           provider_status_expected=provider_status, payload_blobs=payload_blobs,
                           expected_result=expected_status, compiled_control=expect_difference,
                           before_guarded_blobs=before_blobs)
            journal(dict(attempt, stage='before_call'))
            result = int(call(*(value for root, size in zip(roots, lengths, strict=True)
                                for value in (root.pointer, size))))
            after_guarded = [root.owner.raw for root in roots]
            after_blobs = [blobs.add(raw) for raw in after_guarded]
            observations = (list(struct.unpack('<22Q', C.string_at(observer.observations(), 176)))
                            if config is not None else None)
            reached = int(tuple(lengths) == SIZES)
            row = dict(attempt, addresses=addresses, allocation_ranges=ranges, actual=result,
                       observations=observations, provider_calls_expected=reached,
                       after_guarded_blobs=after_blobs)
            trace.write((json.dumps(row, sort_keys=True) + '\n').encode())
            trace.flush()
            journal(dict(attempt, stage='returned', actual=result,
                         after_guarded_blobs=after_blobs))
            actual = [root.read() for root in roots]
            equal = result == expected_status and actual == expected and observations == expected_observations
            assert equal is not expect_difference, (label, result, expected_status,
                [i for i, (a, b) in enumerate(zip(actual, expected)) if a != b],
                observations, expected_observations)
            if expect_difference:
                report['compiled_control_calls'] += 1
                return dict(detected=True, normal_return=True,
                            actual=result, expected=expected_status, guards_unchanged=True,
                            actual_root_sha256=[sha(raw) for raw in actual],
                            expected_root_sha256=[sha(raw) for raw in expected],
                            observations=observations, expected_observations=expected_observations)
            assert actual[:2] == before[:2]
            for offset, size in PRESERVED:
                assert actual[2][offset:offset + size] == before[2][offset:offset + size]
            if config is not None:
                assert observations[0] == reached and observations[1] == 0
            report['cases'].append(dict(name=label, result=result,
                provider='original-HIA' if config is None else 'controlled-C-import',
                provider_calls_expected=reached,
                provider_calls_observed=None if observations is None else observations[0],
                lengths=list(lengths), complete_root_bytes_compared=sum(SIZES),
                guard_bytes_compared=192))
            return actual

        geometry_results = []
        for geometry in geometries:
            prefix = f"ext2-{geometry['block_size']}-i{geometry['inode_size']}"
            image, payloads = geometry['image'], geometry['payloads']
            start_count = len(report['cases'])
            for index, (order, request, ordered_payloads) in enumerate((
                    ('default', default_request, payloads),
                    ('reversed', reverse_request, list(reversed(payloads))))):
                label = prefix + '-' + order
                before = initial(label, image, request, state=bytes(STATE_BYTES),
                                 count=COUNTS[index * 2], phase=PHASES[index])
                report['attempted_original_calls'] += 1
                after = execute(label + '-success', before, payloads=ordered_payloads)
                assert after[2][STATE:STATE + STATE_BYTES] == model.imported_state(*ordered_payloads)
                report['attempted_original_calls'] += 1
                execute(label + '-replay-busy', after, provider_status=MASK - 15)
            original_cases = []
            first_length = word(default_request, 0)
            for packet_at in (16, 16 + first_length):
                for field, value in ((0, 0), (8, 1), (16, 1)):
                    request = bytearray(default_request)
                    put(request, packet_at + field, value)
                    original_cases.append((f'header-{packet_at}-{field}', image,
                                           bytes(request), bytes(STATE_BYTES), MASK - 21))
            for length in (0, 32, 4129, MASK):
                request = bytearray(default_request)
                put(request, 0, length)
                original_cases.append((f'first-length-{length}', image,
                                       bytes(request), bytes(STATE_BYTES), MASK - 21))
            for missing, request in (
                    ('first', model.import_request('/vfs/omega.bin', '/vfs/beta.bin')),
                    ('second', model.import_request('/vfs/alpha.bin', '/vfs/zeta.bin'))):
                assert len(request) == SIZES[1]
                original_cases.append(('absent-' + missing, image, request,
                                       bytes(STATE_BYTES), MASK - 1))
            bad_query = bytearray(default_request)
            put(bad_query, 16, 0)
            for at in (0, 384, 784, 4896, 9023):
                state = bytearray(STATE_BYTES)
                state[at] = 1
                original_cases.append((f'busy-before-query-{at}', image,
                                       bytes(bad_query), bytes(state), MASK - 15))
                original_cases.append((f'busy-before-image-{at}', garbage_image,
                                       default_request, bytes(state), MASK - 15))
            assert len(original_cases) == 22
            for index, (label, data, request, state, expected) in enumerate(original_cases):
                before = initial(prefix + '-' + label, data, request, state=state,
                                 count=COUNTS[index % 4], phase=PHASES[(index // 4) % 2])
                report['attempted_original_calls'] += 1
                execute(prefix + '-' + label, before, provider_status=expected)
            assert len(report['cases']) - start_count == 26
            geometry_results.append(dict(block_size=geometry['block_size'],
                inode_size=geometry['inode_size'], revision=1, image_bytes=SIZES[0],
                original_provider_admitted_calls=26, successes=2, refusals=24,
                default_and_reversed_request_bytes=SIZES[1]))

        control_image = geometries[0]['image']
        for status in STATUSES:
            for count in COUNTS:
                for phase in PHASES:
                    label = f'controlled-{status}-{count}-{phase}'
                    before = initial(label, control_image, default_request, count=count, phase=phase)
                    payload = status ^ count ^ 0x123456789abcdef0
                    report['attempted_controlled_calls'] += 1
                    execute(label, before, config=(status, payload))
        bad_shapes = []
        for index, size in enumerate(SIZES):
            for bad in (0, size - 1, size + 1, MASK):
                lengths = list(SIZES)
                lengths[index] = bad
                bad_shapes.append(tuple(lengths))
        bad_shapes.extend(((0, 0, 0), tuple(size + 1 for size in SIZES), (MASK, MASK, MASK)))
        assert len(set(bad_shapes)) == len(bad_shapes) == 15
        for lengths in bad_shapes:
            label = 'shape-' + '-'.join(map(str, lengths))
            before = initial('original-' + label, control_image, default_request,
                             state=bytes(STATE_BYTES), count=MASK, phase=PHASES[1])
            report['attempted_original_calls'] += 1
            execute('original-' + label, before, lengths=lengths)
            before = initial('controlled-' + label, control_image, default_request,
                             count=MASK, phase=PHASES[1])
            report['attempted_controlled_calls'] += 1
            execute('controlled-' + label, before, lengths=lengths,
                    config=(0x8000000100000007, 0x23456789abcdef01))
        assert len(report['cases']) == 178
        assert report['attempted_original_calls'] == 67
        assert report['attempted_controlled_calls'] == 111
        for control, row, library, function in compiled_controls:
            before = initial('control-' + control['name'], control_image, default_request,
                             count=MASK, phase=PHASES[1])
            row.update(execute(control['name'], before, lengths=control['lengths'],
                config=(0x8000000100000007, 0x23456789abcdef01),
                chosen=function, observer=library, expect_difference=True))
        trace.close()
        trace = None
        replay = verify_saved(output / 'calls.jsonl.gz', blobs)
        assert replay['original_graph_coordinator_calls'] == 67
        assert replay['controlled_graph_coordinator_calls'] == 111
        assert replay['original_provider_admitted_calls'] == 52
        assert replay['observed_controlled_import_calls'] == 96
        assert replay['original_graph_shape_refusals'] == replay['controlled_graph_shape_refusals'] == 15
        assert replay['compiled_control_calls'] == report['compiled_control_calls'] == len(controls()) == 18
        native.verify(built)
        assert identity(args.native_report) == report['native_report']
        assert identity(controlled_path) == linked['library']
        assert native.text_bindings({native.EXPORT: built['caller']}, controlled_path) == linked['text_binding']
        assert identity(double_object) == double_identity
        for library, check_loaded in retained_libraries:
            check_loaded()
        for row in report['compiled_controls']:
            compiled = row['native']; path = Path(compiled['path'])
            assert row['detected'] is True and row['normal_return'] is True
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
        for name, row in fixture_inputs.items():
            assert identity(name) == row
        for saved in manifests:
            assert identity(saved['manifest']['path']) == saved['manifest']
            assert json.loads(Path(saved['manifest']['path']).read_bytes()) == saved['data']
            for row in saved['data']['tools'].values():
                assert identity(row['path'])['sha256'] == row['sha256']
        assert identity(output / 'seed.bin') == report['seed']
        report.update(status='PASS', actual_coordinator_calls=178,
            original_graph_coordinator_calls=67, controlled_graph_coordinator_calls=111,
            original_provider_admitted_calls=52, observed_controlled_import_calls=96,
            original_graph_shape_refusals=15, controlled_graph_shape_refusals=15,
            original_provider_success_cases=4, original_provider_refusal_cases=48,
            compiled_normal_return_controls=18, total_native_coordinator_calls=196,
            complete_root_bytes_compared=sum(SIZES)*178, guard_bytes_compared=192*178,
            compiled_control_root_bytes_compared=sum(SIZES)*18,
            compiled_control_guard_bytes_compared=192*18,
            preserved_startup_intervals=[list(row) for row in PRESERVED],
            unchanged_startup_bytes_per_call=175200, provider_status_bits=64,
            no_unowned_status_publication=True, image_and_request_unchanged=True,
            geometry_results=geometry_results, independent_trace_readback=replay,
            root_blob_storage=replay['blob_verification'],
            trace=identity(output / 'calls.jsonl.gz'), attempts=identity(output / 'attempts.jsonl'),
            test_double_object=double_identity,
            all_fixture_bytes_authored_after_native_freeze=True,
            all_original_and_control_libraries_frozen_before_fixtures=True,
            controlled_provider_calls_not_credited_as_originals=True,
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiled_controls_not_added_to_production_call_count=True,
            bounded_resident_import=True, demand_ext2_backend=False,
            complete_runtime_stack_physical_ownership_and_guest_qualification_pending=True)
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
