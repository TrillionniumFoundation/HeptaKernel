#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guarded complete-root host qualification and independent saved replay."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
import mmap
import os
from pathlib import Path
import resource
import secrets
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start host qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_import_start_build_support as native
import disk_init_import_start_model as model
import ext2_vfs_fixture_support as fixtures

SCHEMA = 'heptakernel.disk-init-import-start-host.v1'
DOUBLE = ROOT / 'tests/fixtures/disk_init_import_start_double.c'
GEOMETRIES = ((1024, 128, 0), (2048, 256, 1), (4096, 256, 1))
STATUSES = (0, 1, 16, 1 << 32, (1 << 32) + 16, (1 << 63),
            (1 << 63) + 16, model.MASK - 21, model.MASK - 70, model.MASK)
sha, identity = native.sha, native.identity


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def source_paths():
    return sorted(set(native.source_paths()) | native.python_closure([Path(__file__), Path(model.__file__),
        Path(fixtures.__file__)]) | {DOUBLE})


def source_snapshot():
    return {str(p.relative_to(ROOT)): identity(p) for p in source_paths()}


def verify_fixtures(manifests, output, frozen_monotonic_ns):
    assert len(manifests) == len(GEOMETRIES)
    totals = dict(images=0, image_bytes=0, metadata_observations=0, payloads=0)
    for index, (manifest, geometry) in enumerate(zip(manifests, GEOMETRIES, strict=True)):
        directory = output / f'fixture-{index}'
        saved = json.loads((directory / 'manifest.json').read_bytes())
        assert saved == manifest
        block, inode, revision = geometry
        assert (manifest['block_size'], manifest['inode_size'], manifest['revision']) == geometry
        assert manifest['block_count'] * block == model.SIZES[0]
        assert manifest['schema'] == 'heptakernel.ext2-vfs-fixture.v1'
        assert manifest['frozen_monotonic_ns'] == frozen_monotonic_ns
        assert manifest['created_monotonic_ns'] > frozen_monotonic_ns
        assert manifest['vfs_authored_monotonic_ns'] > frozen_monotonic_ns
        assert manifest['independent_dump_verified'] is True and manifest['compact'] is True
        assert manifest['host_mounts'] == 0 and manifest['vfs_capacity_bytes'] == 4096
        image = Path(manifest['image'])
        assert image == directory / 'ext2.img'
        image_id = identity(image)
        assert image_id['bytes'] == manifest['image_bytes'] == model.SIZES[0]
        assert image_id['sha256'] == manifest['image_sha256']
        assert set(manifest['tools']) == {'mke2fs', 'debugfs', 'e2fsck'}
        for row in manifest['tools'].values():
            assert identity(row['path'])['sha256'] == row['sha256']
        commands = json.loads((directory / 'commands.json').read_bytes())
        assert commands == manifest['commands']
        metadata_seen = set()
        for row in commands:
            assert row['exit'] == 0
            assert row['environment_overrides'] == dict(LC_ALL='C', MKE2FS_CONFIG='/dev/null')
            for stream in ('stdout', 'stderr'):
                path = Path(row[stream])
                assert path.is_relative_to(directory)
                assert sha(path.read_bytes()) == row[stream + '_sha256']
            if Path(row['stdout']).name.startswith('vfs-stat-'):
                argv = row['argv']
                assert len(argv) == 4 and argv[:2] == [manifest['tools']['debugfs']['path'], '-R']
                assert argv[3] == str(image)
                operation, selected = shlex.split(argv[2])
                assert operation == 'stat' and selected not in metadata_seen
                observed = fixtures.base.debugfs_metadata(Path(row['stdout']).read_text(), block)
                assert observed == manifest['metadata'][selected]
                metadata_seen.add(selected)
        assert metadata_seen == set(manifest['metadata'])
        for selected, row in manifest['files'].items():
            payload = Path(row['payload_path'])
            assert payload.is_relative_to(directory)
            data = payload.read_bytes()
            assert len(data) == row['size'] and sha(data) == row['sha256']
            assert row['metadata'] == manifest['metadata'][selected]
            totals['payloads'] += 1
        totals['images'] += 1
        totals['image_bytes'] += image_id['bytes']
        totals['metadata_observations'] += len(metadata_seen)
    return dict(**totals, original_fixture_manifests_authenticated=True,
                independent_debugfs_metadata_reparsed=True, tools_reread_unchanged=True,
                all_fixture_bytes_authored_after_native_freeze=True)


class Root:
    def __init__(self, raw):
        self.size = len(raw)
        self.owner = C.create_string_buffer(self.guarded(raw), self.size + 64)
        self.pointer = C.addressof(self.owner) + 32

    @staticmethod
    def guarded(raw):
        return b'\x69' * 32 + bytes(raw) + b'\xb7' * 32

    def read(self):
        raw = self.owner.raw
        assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
        return raw[32:-32]


def allocation_rows(roots):
    ranges = [(C.addressof(root.owner), C.addressof(root.owner) + root.size + 64) for root in roots]
    ordered = sorted(ranges)
    assert all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:]))
    return dict(addresses=[root.pointer for root in roots], allocation_ranges=ranges)


def validate_allocations(row):
    ranges = row['allocation_ranges']
    assert len(ranges) == len(row['addresses']) == 3
    for (first, last), pointer, size in zip(ranges, row['addresses'], model.SIZES, strict=True):
        assert type(first) is type(last) is type(pointer) is int
        assert last - first == size + 64 and pointer == first + 32
    ordered = sorted(ranges)
    assert all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:]))


def load_function(path):
    path = Path(path).resolve()
    frozen = identity(path)
    parsed = native.elf(path.read_bytes())
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 3
    function.restype = C.c_uint64
    section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert identity(path) == frozen
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def build_double(output, report):
    output.mkdir(parents=True, exist_ok=False)
    compiler, linker = Path(shutil.which('gcc')).resolve(), Path(shutil.which('ld')).resolve()
    inputs = dict(compiler=identity(compiler), linker=identity(linker), fixture=identity(DOUBLE),
                  caller=identity(report['caller']['path']))
    obj, library = output / 'double.o', output / 'controlled.so'
    commands = [[str(compiler), '-std=c11', '-O2', '-fPIC', '-Wall', '-Wextra', '-Werror',
                 '-c', str(DOUBLE), '-o', str(obj)],
                [str(linker), '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack',
                 '-o', str(library), report['caller']['path'], str(obj)]]
    for index, argv in enumerate(commands):
        p = subprocess.run(argv, capture_output=True, timeout=60)
        (output / f'{index}.stdout').write_bytes(p.stdout)
        (output / f'{index}.stderr').write_bytes(p.stderr)
        assert p.returncode == 0 and not p.stdout and not p.stderr, (argv, p.returncode, p.stderr)
    assert all(identity(row['path']) == row for row in inputs.values())
    binding = native.text_bindings({native.EXPORT: report['caller']}, library, original_providers=False)
    result = dict(inputs=inputs, commands=commands, library=identity(library), fixture_object=identity(obj),
        caller_binding=binding, original_provider_graph=False, ordinary_native_prelink_claimed=False)
    write_json(output / 'report.json', result)
    return result


class Journal:
    def __init__(self, output):
        self.path = output / 'journal.jsonl'
        self.stream = self.path.open('x')
        self.counter_path = output / 'counters.json'
        self.counts = dict(attempted=0, returned=0, verified=0, records=0, phase='STARTED')
        self.save()

    def save(self):
        write_json(self.counter_path, self.counts)

    def record(self, phase, row):
        self.stream.write(json.dumps(dict(phase=phase, **row), sort_keys=True) + '\n')
        self.stream.flush()
        os.fsync(self.stream.fileno())
        self.counts['records'] += 1
        self.save()

    def close(self):
        self.stream.close()


def record_asset(output, raw):
    name = sha(raw) + '.bin'
    path = output / 'assets' / name
    path.parent.mkdir(exist_ok=True)
    if path.exists():
        assert path.read_bytes() == raw
    else:
        path.write_bytes(raw)
    return identity(path)


def ordinary_campaign(output, function, reread, seed, manifests, journal):
    rows = model.cases(seed)
    totals = dict(calls=0, successful=0, refused=0, history_calls=0, complete_root_bytes=0)
    disk_assets = {}
    with gzip.open(output / 'ordinary.jsonl.gz', 'wt', encoding='utf-8') as stream:
        for geometry, manifest in enumerate(manifests):
            original = Path(manifest['image']).read_bytes()
            assert len(original) == model.SIZES[0] and sha(original) == manifest['image_sha256']
            variants = model.disk_variants(original)
            assets = {name: record_asset(output, raw) for name, raw in variants.items()}
            disk_assets[str(geometry)] = assets
            disks = {name: Root(raw) for name, raw in variants.items()}
            files = model.oracle_files(manifest)
            sequence = list(rows)
            history_control = model.control(seed, f'history-{geometry}', model.MASK - 3, model.MASK)
            sequence.extend(dict(name=f'history-{i}', kind='history', control=history_control,
                state=bytes(9024), disk='valid', lengths=model.SIZES) for i in range(8))
            previous = None
            history_roots = None
            for case in sequence:
                history = case['kind'] == 'history'
                if history and history_roots is not None:
                    roots = history_roots
                    assert (roots[1].read(), roots[2].read()) == previous
                else:
                    roots = [disks[case['disk']], Root(case['control']), Root(case['state'])]
                    if history:
                        history_roots = roots
                index = totals['calls']
                before = [root.read() for root in roots]
                assert before[0] == variants[case['disk']]
                if not history or previous is None:
                    assert before[1:] == [case['control'], case['state']]
                expected, control, state = model.prediction(before[1], before[2], case['lengths'], case['disk'], files)
                addresses = allocation_rows(roots)
                row = dict(index=index, geometry=geometry, name=case['name'], kind=case['kind'],
                    lengths=list(case['lengths']), disk_kind=case['disk'], disk_before=assets[case['disk']],
                    before_control_guarded_hex=Root.guarded(before[1]).hex(),
                    before_state_guarded_hex=Root.guarded(before[2]).hex(), **addresses)
                journal.record('prepared', dict(index=index, name=case['name'], geometry=geometry,
                    before_sha256=[sha(raw) for raw in before]))
                reread()
                journal.counts['attempted'] += 1
                journal.record('attempted', dict(index=index))
                actual = int(function(*(value for root, length in zip(roots, case['lengths'], strict=True)
                                        for value in (root.pointer, length))))
                journal.counts['returned'] += 1
                after = [root.read() for root in roots]
                row.update(actual=actual, disk_after=record_asset(output, after[0]),
                    after_control_guarded_hex=Root.guarded(after[1]).hex(),
                    after_state_guarded_hex=Root.guarded(after[2]).hex())
                journal.record('returned', dict(index=index, actual=actual, after_sha256=[sha(raw) for raw in after]))
                stream.write(json.dumps(row, sort_keys=True) + '\n')
                stream.flush()
                assert actual == expected and after == [before[0], control, state], (geometry, case['name'], actual, expected)
                assert before[1][512:] == after[1][512:]
                reread()
                journal.counts['verified'] += 1
                journal.record('verified', dict(index=index))
                totals['calls'] += 1
                totals['successful'] += int(actual == 0)
                totals['refused'] += int(actual != 0)
                totals['history_calls'] += int(history)
                totals['complete_root_bytes'] += 2 * sum(model.SIZES)
                if history:
                    previous = (after[1], after[2])
            for kind, root in disks.items():
                assert root.read() == variants[kind]
    assert totals['calls'] == len(GEOMETRIES) * (len(rows) + 8)
    return dict(**totals, cases_per_geometry=len(rows), geometries=len(GEOMETRIES), disk_assets=disk_assets)


def controlled_prediction(control, state, lengths, prepared, imported, marker):
    if tuple(lengths) != model.SIZES:
        return (-22) & model.MASK, bytes(control), bytes(state), 0, 0
    control, state = bytearray(control), bytearray(state)
    control[511] ^= marker & 255
    if prepared:
        return prepared, bytes(control), bytes(state), 1, 0
    state[9023] ^= (marker >> 8) & 255
    return imported, bytes(control), bytes(state), 1, 1


def controlled_campaign(output, function, library, reread, seed):
    configure = library.import_start_configure
    configure.argtypes, configure.restype = [C.c_uint64] * 3, None
    observed = (C.c_uint64 * 12).in_dll(library, 'import_start_observed')
    disk = Root(hashlib.shake_256(seed + b'controlled-disk').digest(model.SIZES[0]))
    disk_asset = record_asset(output, disk.read())
    plans = [(a, b, model.SIZES) for a in STATUSES for b in STATUSES]
    plans += [(0, model.MASK, lengths) for lengths in model.shape_rows()]
    totals = dict(calls=0, prepare_calls=0, import_calls=0, high_word_prepare_refusals=0)
    journal_dir = output / 'controlled-journal'
    journal_dir.mkdir()
    journal = Journal(journal_dir)
    with gzip.open(output / 'controlled.jsonl.gz', 'wt', encoding='utf-8') as stream:
        for index, (prepared, imported, lengths) in enumerate(plans):
            marker = 0xa500 | (index % 255 + 1)
            before_control = model.control(seed, f'controlled-{index}', index, model.MASK)
            before_state = hashlib.shake_256(seed + f'state-{index}'.encode()).digest(9024)
            roots = [disk, Root(before_control), Root(before_state)]
            row = dict(index=index, prepared=prepared, imported=imported, marker=marker, lengths=list(lengths),
                disk_before=disk_asset, before_control_guarded_hex=Root.guarded(before_control).hex(),
                before_state_guarded_hex=Root.guarded(before_state).hex(), **allocation_rows(roots))
            configure(prepared, imported, marker)
            assert list(observed) == [0] * 12
            reread()
            journal.record('prepared', dict(index=index, before_sha256=[sha(disk.read()), sha(before_control), sha(before_state)]))
            journal.counts['attempted'] += 1
            journal.record('attempted', dict(index=index))
            actual = int(function(*(value for root, length in zip(roots, lengths, strict=True)
                                    for value in (root.pointer, length))))
            journal.counts['returned'] += 1
            seen = list(observed)
            expected, control, state, prepared_calls, imported_calls = controlled_prediction(
                before_control, before_state, lengths, prepared, imported, marker)
            wanted = ([1, roots[1].pointer, 512, prepared] if prepared_calls else [0] * 4)
            wanted += ([1, roots[0].pointer, 4194304, roots[1].pointer + 512, 107,
                        roots[2].pointer, 9024, imported] if imported_calls else [0] * 8)
            row.update(actual=actual, observations=seen, disk_after=record_asset(output, disk.read()),
                after_control_guarded_hex=Root.guarded(roots[1].read()).hex(),
                after_state_guarded_hex=Root.guarded(roots[2].read()).hex())
            journal.record('returned', dict(index=index, actual=actual,
                after_sha256=[sha(disk.read()), sha(roots[1].read()), sha(roots[2].read())], observations=seen))
            stream.write(json.dumps(row, sort_keys=True) + '\n')
            stream.flush()
            assert actual == expected and seen == wanted
            assert roots[1].read() == control and roots[2].read() == state and disk.read() == Path(disk_asset['path']).read_bytes()
            reread()
            journal.counts['verified'] += 1
            journal.record('verified', dict(index=index))
            totals['calls'] += 1
            totals['prepare_calls'] += prepared_calls
            totals['import_calls'] += imported_calls
            totals['high_word_prepare_refusals'] += int(prepared > 0xffffffff and prepared & 0xffffffff in (0, 16) and prepared_calls)
    assert totals['calls'] == len(STATUSES) ** 2 + len(model.shape_rows())
    journal.counts['phase'] = 'DONE'
    journal.save()
    journal.close()
    return totals


def protected_campaign(output, function):
    folder = output / 'protected'
    folder.mkdir()
    child = os.fork()
    if child == 0:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        signal.alarm(60)
        result = dict(status='FAIL', attempted=0, returned=0, rows=[])
        try:
            libc = C.CDLL(None, use_errno=True)
            libc.mmap.argtypes = [C.c_void_p, C.c_size_t, C.c_int, C.c_int, C.c_int, C.c_long]
            libc.mmap.restype = C.c_void_p
            libc.munmap.argtypes, libc.munmap.restype = [C.c_void_p, C.c_size_t], C.c_int
            pointers = [int(libc.mmap(None, mmap.PAGESIZE, 0, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, -1, 0)) for _ in range(3)]
            assert len(set(pointers)) == 3 and all(p not in (0, model.MASK) for p in pointers)
            for lengths in model.shape_rows():
                result['attempted'] += 1
                write_json(folder / 'refusals.json', result)
                actual = int(function(*(v for pointer, length in zip(pointers, lengths, strict=True) for v in (pointer, length))))
                result['returned'] += 1
                result['rows'].append(dict(lengths=list(lengths), pointers=pointers, actual=actual))
                assert actual == (-22) & model.MASK
            assert all(libc.munmap(pointer, mmap.PAGESIZE) == 0 for pointer in pointers)
            result.update(status='PASS', mapping_protection='PROT_NONE', complete_backing_for_invalid_shapes_claimed=False)
        except BaseException as error:
            result['error'] = repr(error)
        write_json(folder / 'refusals.json', result)
        os._exit(0 if result['status'] == 'PASS' else 2)
    waited, status = os.waitpid(child, 0)
    assert waited == child and os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
    result = json.loads((folder / 'refusals.json').read_bytes())
    assert result['status'] == 'PASS' and result['attempted'] == result['returned'] == len(model.shape_rows())
    # A separate positive fault control proves the same original image does
    # execute the provider when all lengths are valid. It is not a normal return.
    child = os.fork()
    if child == 0:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        signal.alarm(60)
        libc = C.CDLL(None)
        libc.mmap.argtypes = [C.c_void_p, C.c_size_t, C.c_int, C.c_int, C.c_int, C.c_long]
        libc.mmap.restype = C.c_void_p
        pointers = [int(libc.mmap(None, mmap.PAGESIZE, 0, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, -1, 0)) for _ in range(3)]
        assert len(set(pointers)) == 3 and all(p not in (0, model.MASK) for p in pointers)
        write_json(folder / 'fault-attempt.json', dict(attempted=1, returned=0, pointers=pointers, lengths=list(model.SIZES)))
        function(*(v for pointer, length in zip(pointers, model.SIZES, strict=True) for v in (pointer, length)))
        write_json(folder / 'unexpected-return.json', dict(returned=1))
        os._exit(3)
    waited, status = os.waitpid(child, 0)
    assert waited == child and os.WIFSIGNALED(status) and os.WTERMSIG(status) in (signal.SIGSEGV, signal.SIGBUS), status
    assert not (folder / 'unexpected-return.json').exists()
    result.update(expected_faults=1, expected_fault_signal=os.WTERMSIG(status),
                  original_component_attempts=len(model.shape_rows()) + 1, original_component_returns=len(model.shape_rows()))
    write_json(folder / 'report.json', result)
    return result


def unguard(hexadecimal, size):
    raw = bytes.fromhex(hexadecimal)
    assert len(raw) == size + 64 and raw == Root.guarded(raw[32:-32])
    return raw[32:-32]


def verify_saved(output):
    output = Path(output).resolve()
    if output.is_file():
        output = output.parent
    report = json.loads((output / 'report.json').read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    assert report['source_inputs'] == source_snapshot()
    for row in report['artifacts'].values():
        assert identity(row['path']) == row
    assert identity(report['native_report']['path']) == report['native_report']
    native_report = native.verify(report['native_report']['path'])
    assert report['native_graph'] == native_report['graph'] and report['native_stack'] == native_report['stack']
    assert report['native_text_binding'] == native_report['native_text_binding']
    seed = bytes.fromhex(report['seed'])
    planned = model.cases(seed)
    manifests = report['fixtures']
    assert report['ordinary_case_plan'] == len(planned) == 809
    assert report['ordinary_histories_per_geometry'] == 8
    assert report['fixture_readback'] == verify_fixtures(manifests, output, report['native_frozen_monotonic_ns'])
    ordinary = dict(calls=0, successful=0, refused=0, history_calls=0, complete_root_bytes=0)
    previous, addresses = {}, {}
    files = [model.oracle_files(manifest) for manifest in manifests]
    disk_variants = [model.disk_variants(Path(manifest['image']).read_bytes()) for manifest in manifests]
    with gzip.open(output / 'ordinary.jsonl.gz', 'rt', encoding='utf-8') as stream, (output / 'journal.jsonl').open() as journal:
        for row in map(json.loads, stream):
            index = ordinary['calls']
            assert row['index'] == index
            geometry, local = divmod(index, len(planned) + 8)
            assert row['geometry'] == geometry and geometry < len(GEOMETRIES)
            before_control = unguard(row['before_control_guarded_hex'], 619)
            before_state = unguard(row['before_state_guarded_hex'], 9024)
            after_control = unguard(row['after_control_guarded_hex'], 619)
            after_state = unguard(row['after_state_guarded_hex'], 9024)
            validate_allocations(row)
            if local < len(planned):
                case = planned[local]
                assert (row['name'], row['kind'], row['lengths'], row['disk_kind']) == (
                    case['name'], case['kind'], list(case['lengths']), case['disk'])
                assert (before_control, before_state) == (case['control'], case['state'])
            else:
                number = local - len(planned)
                assert row['name'] == f'history-{number}' and row['kind'] == 'history'
                assert row['lengths'] == list(model.SIZES) and row['disk_kind'] == 'valid'
                if number == 0:
                    assert before_control == model.control(seed, f'history-{geometry}', model.MASK - 3, model.MASK)
                    assert before_state == bytes(9024)
                    addresses[geometry] = row['addresses']
                else:
                    assert (before_control, before_state) == previous[geometry] and row['addresses'] == addresses[geometry]
            disk = disk_variants[geometry][row['disk_kind']]
            for field in ('disk_before', 'disk_after'):
                assert identity(row[field]['path']) == row[field] and Path(row[field]['path']).read_bytes() == disk
            expected, control, state = model.prediction(before_control, before_state, row['lengths'], row['disk_kind'], files[geometry])
            assert row['actual'] == expected and (after_control, after_state) == (control, state)
            assert before_control[512:] == after_control[512:]
            records = [json.loads(next(journal)) for _ in range(4)]
            assert [r['phase'] for r in records] == ['prepared', 'attempted', 'returned', 'verified']
            assert all(r['index'] == index for r in records)
            assert records[0]['name'] == row['name'] and records[0]['geometry'] == geometry
            assert records[0]['before_sha256'] == [sha(disk), sha(before_control), sha(before_state)]
            assert records[2]['actual'] == expected and records[2]['after_sha256'] == [sha(disk), sha(control), sha(state)]
            ordinary['calls'] += 1
            ordinary['successful'] += int(expected == 0)
            ordinary['refused'] += int(expected != 0)
            ordinary['history_calls'] += int(row['kind'] == 'history')
            ordinary['complete_root_bytes'] += 2 * sum(model.SIZES)
            if row['kind'] == 'history':
                previous[geometry] = (control, state)
        assert journal.read() == ''
    assert ordinary['calls'] == len(GEOMETRIES) * (len(planned) + 8)
    assert all(report['ordinary'][key] == value for key, value in ordinary.items())
    counters = json.loads((output / 'counters.json').read_bytes())
    assert counters == dict(attempted=ordinary['calls'], returned=ordinary['calls'], verified=ordinary['calls'],
                           records=4 * ordinary['calls'], phase='DONE')
    controlled = dict(calls=0, prepare_calls=0, import_calls=0, high_word_prepare_refusals=0)
    plans = [(a, b, model.SIZES) for a in STATUSES for b in STATUSES]
    plans += [(0, model.MASK, lengths) for lengths in model.shape_rows()]
    with gzip.open(output / 'controlled.jsonl.gz', 'rt', encoding='utf-8') as stream, (output / 'controlled-journal/journal.jsonl').open() as journal:
        for row in map(json.loads, stream):
            index = controlled['calls']
            assert row['index'] == index
            prepared, imported, lengths = plans[index]
            marker = 0xa500 | (index % 255 + 1)
            assert (row['prepared'], row['imported'], row['lengths'], row['marker']) == (prepared, imported, list(lengths), marker)
            validate_allocations(row)
            before_control = unguard(row['before_control_guarded_hex'], 619)
            before_state = unguard(row['before_state_guarded_hex'], 9024)
            assert before_control == model.control(seed, f'controlled-{index}', index, model.MASK)
            assert before_state == hashlib.shake_256(seed + f'state-{index}'.encode()).digest(9024)
            expected, control, state, pc, ic = controlled_prediction(before_control, before_state, lengths, prepared, imported, marker)
            assert row['actual'] == expected
            assert unguard(row['after_control_guarded_hex'], 619) == control and unguard(row['after_state_guarded_hex'], 9024) == state
            a = row['addresses']
            wanted = ([1, a[1], 512, prepared] if pc else [0] * 4)
            wanted += ([1, a[0], 4194304, a[1] + 512, 107, a[2], 9024, imported] if ic else [0] * 8)
            assert row['observations'] == wanted
            assert row['disk_before'] == row['disk_after'] and identity(row['disk_before']['path']) == row['disk_before']
            assert Path(row['disk_before']['path']).read_bytes() == hashlib.shake_256(seed + b'controlled-disk').digest(model.SIZES[0])
            records = [json.loads(next(journal)) for _ in range(4)]
            assert [r['phase'] for r in records] == ['prepared', 'attempted', 'returned', 'verified']
            assert all(r['index'] == index for r in records)
            assert records[0]['before_sha256'] == [row['disk_before']['sha256'], sha(before_control), sha(before_state)]
            assert records[2]['actual'] == expected and records[2]['observations'] == wanted
            assert records[2]['after_sha256'] == [row['disk_after']['sha256'], sha(control), sha(state)]
            controlled['calls'] += 1
            controlled['prepare_calls'] += pc
            controlled['import_calls'] += ic
            controlled['high_word_prepare_refusals'] += int(prepared > 0xffffffff and prepared & 0xffffffff in (0, 16) and pc)
        assert journal.read() == ''
    assert controlled == report['controlled'] and controlled['calls'] == len(plans)
    assert json.loads((output / 'controlled-journal/counters.json').read_bytes()) == dict(
        attempted=len(plans), returned=len(plans), verified=len(plans), records=4 * len(plans), phase='DONE')
    double = report['controlled_build']
    assert all(identity(row['path']) == row for row in double['inputs'].values())
    assert identity(double['library']['path']) == double['library'] and identity(double['fixture_object']['path']) == double['fixture_object']
    assert double['caller_binding'] == native.text_bindings({native.EXPORT: native_report['caller']},
        double['library']['path'], original_providers=False)
    assert double['original_provider_graph'] is double['ordinary_native_prelink_claimed'] is False
    protected = json.loads((output / 'protected/report.json').read_bytes())
    assert protected == report['protected'] and protected['status'] == 'PASS'
    assert protected['attempted'] == protected['returned'] == 24 and protected['expected_faults'] == 1
    assert protected['expected_fault_signal'] in (signal.SIGSEGV, signal.SIGBUS)
    assert len(protected['rows']) == 24
    for row, lengths in zip(protected['rows'], model.shape_rows(), strict=True):
        assert row['lengths'] == list(lengths) and row['actual'] == (-22) & model.MASK
        assert len(set(row['pointers'])) == 3 and all(p not in (0, model.MASK) for p in row['pointers'])
    fault = json.loads((output / 'protected/fault-attempt.json').read_bytes())
    assert (fault['attempted'], fault['returned'], fault['lengths']) == (1, 0, list(model.SIZES))
    assert not (output / 'protected/unexpected-return.json').exists()
    total = ordinary['calls'] + controlled['calls'] + protected['original_component_attempts']
    assert report['actual_component_attempts'] == total and report['actual_component_returns'] == total - 1
    assert report['runtime_qualified'] is False and report['guest_executions'] == 0
    assert report['original_provider_calls_independently_observed'] is False
    assert report['full_linux_acceptance'] == 'HOLD'
    return dict(status='PASS', ordinary=ordinary, controlled=controlled, protected_returns=24, expected_faults=1,
        original_component_attempts=ordinary['calls'] + 25, controlled_component_attempts=controlled['calls'],
        actual_component_attempts=total, actual_component_returns=total - 1, additional_native_entries=0,
        additional_guest_executions=0, complete_observation_replay=True)


def run(output, native_report_path):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), runtime_qualified=False,
        guest_executions=0, original_provider_calls_independently_observed=False,
        full_linux_acceptance='HOLD', controlled_providers_are_original=False)
    journal = None
    try:
        source_inputs = source_snapshot()
        native_report_path = Path(native_report_path).resolve()
        native_report_id = identity(native_report_path)
        native_report = native.verify(native_report_path)
        seed = secrets.token_bytes(32)
        freeze = time.monotonic_ns()
        controlled_build = build_double(output / 'controlled-build', native_report)
        library, function, reread = load_function(native_report['shared_library']['path'])
        controlled_library, controlled_function, controlled_reread = load_function(controlled_build['library']['path'])
        manifests = []
        for index, (block, inode, revision) in enumerate(GEOMETRIES):
            manifests.append(fixtures.generate_image(output / f'fixture-{index}', block, inode, revision,
                frozen_monotonic_ns=freeze, block_count=4194304 // block))
        fixture_readback = verify_fixtures(manifests, output, freeze)
        report.update(source_inputs=source_inputs, native_report=native_report_id, seed=seed.hex(),
            native_graph=native_report['graph'], native_stack=native_report['stack'],
            native_text_binding=native_report['native_text_binding'], controlled_build=controlled_build,
            fixtures=manifests, fixture_readback=fixture_readback, native_frozen_monotonic_ns=freeze,
            ordinary_case_plan=809, ordinary_histories_per_geometry=8)
        write_json(output / 'report.json', report)
        journal = Journal(output)
        report['ordinary'] = ordinary_campaign(output, function, reread, seed, manifests, journal)
        journal.counts['phase'] = 'DONE'
        journal.save()
        journal.close()
        journal = None
        report['controlled'] = controlled_campaign(output, controlled_function, controlled_library, controlled_reread, seed)
        report['protected'] = protected_campaign(output, function)
        reread()
        controlled_reread()
        assert source_snapshot() == source_inputs and identity(native_report_path) == native_report_id
        native.verify(native_report)
        count = report['ordinary']['calls'] + report['controlled']['calls'] + report['protected']['original_component_attempts']
        report.update(status='PASS', actual_component_attempts=count, actual_component_returns=count - 1,
            source_inputs_unchanged=True, complete_loaded_text_unchanged=True)
        report['artifacts'] = {str(p.relative_to(output)): identity(p) for p in sorted(output.rglob('*'))
                               if p.is_file() and p != output / 'report.json'}
        write_json(output / 'report.json', report)
        report['complete_readback'] = verify_saved(output)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if journal is not None:
            journal.close()
        write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only:
        assert args.native_report is None and args.output is None
        result = verify_saved(args.verify_only)
    else:
        assert args.native_report is not None and args.output is not None
        result = run(args.output, args.native_report)
        result = {key: result[key] for key in ('status', 'actual_component_attempts', 'actual_component_returns',
                                              'guest_executions', 'runtime_qualified', 'complete_readback')}
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
