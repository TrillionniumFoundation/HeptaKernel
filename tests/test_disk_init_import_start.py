#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify compact import coordination against original ext2 and host observers."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import secrets
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start host qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_import_start_build_support as native
import ext2_fixture_support as base
import ext2_vfs_fixture_support as fixtures
import ext2_vfs_host_support as model
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
SIZES = (4194304, 107, 83120)
STATE_AT, STATE_BYTES = 74096, 9024
DOUBLE = ROOT / 'tests/fixtures/disk_init_import_start_double.c'
ERRNO_BASIS = tuple(ROOT / name for name in (
    'compatibility/ext2-readonly-abi.json', 'compatibility/ext2-vfs-import-abi.json',
    'tests/test_ext2_readonly.py', 'tests/test_ext2_vfs_import.py'))
sha, identity = native.sha, native.identity
SCHEMA = 'heptakernel.disk-init-import-start-host.v1'


def word(raw, offset):
    return struct.unpack_from('<Q', raw, offset)[0]


def put(raw, offset, value):
    struct.pack_into('<Q', raw, offset, value & MASK)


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


class Blobs:
    def __init__(self, path):
        self.path = path
        path.mkdir()
        self.records = {}

    def put(self, raw):
        digest = sha(raw)
        if digest not in self.records:
            target = self.path / (digest + '.bin.gz')
            target.write_bytes(gzip.compress(raw, compresslevel=1, mtime=0))
            assert gzip.decompress(target.read_bytes()) == raw
            self.records[digest] = dict(sha256=digest, bytes=len(raw), compressed=identity(target))
        return dict(sha256=digest, bytes=len(raw))


def prediction(before, lengths, configuration, pointers):
    """Expected writes are constructed without executing the HIA parser."""
    disk, request, startup = before
    after = [disk, request, bytearray(startup)]
    boundary = [0] * 20 if configuration['kind'] == 'controlled' else None
    if tuple(lengths) != SIZES:
        return MASK - 21, list(map(bytes, after)), boundary
    put(after[2], 16, 4)
    put(after[2], 56, word(startup, 56) + 1)
    status = configuration['status'] & MASK
    if boundary is not None:
        state = startup[STATE_AT:]
        boundary = [1, 0, pointers[0], SIZES[0], pointers[1], SIZES[1],
                    pointers[2] + STATE_AT, STATE_BYTES, 4,
                    (word(startup, 56) + 1) & MASK, word(startup, 24),
                    word(disk, 0), word(disk, len(disk) - 8),
                    word(request, 0), word(request, len(request) - 8),
                    word(state, 0), word(state, len(state) - 8), status, 0, 0]
        for offset, value in ((0, 0xa1), (4000, 0xb2), (9023, 0xc3)):
            after[2][STATE_AT + offset] = value
    elif status == 0:
        first, second = configuration['payloads']
        after[2][STATE_AT:] = model.imported_state(first, second)
    return status, list(map(bytes, after)), boundary


def load_function(path, controlled=False):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 3
    function.restype = C.c_uint64
    parsed = native.elf(path.read_bytes())
    section = parsed['sections']['.text']
    address = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']

    def reread():
        assert C.string_at(address + section['address'], section['size']) == section['data']

    reread()
    if controlled:
        library.configure.argtypes = [C.c_void_p] * 3 + [C.c_uint64]
        library.configure.restype = None
        library.observations.argtypes = []
        library.observations.restype = C.POINTER(C.c_uint64)
    return library, function, reread


def source_paths():
    paths = {Path(__file__).resolve(), DOUBLE, *ERRNO_BASIS, *native.source_paths()}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def control_sources():
    source = native.SOURCE.read_bytes()
    rows = (
        ('disk-shape', b'disk_expected:usize = const() {"value":4194304}', b'disk_expected:usize = const() {"value":4194303}', False),
        ('request-shape', b'request_expected:usize = const() {"value":107}', b'request_expected:usize = const() {"value":106}', False),
        ('startup-shape', b'startup_expected:usize = const() {"value":83120}', b'startup_expected:usize = const() {"value":83119}', False),
        ('phase-value', b'phase:u64 = const() {"value":4}', b'phase:u64 = const() {"value":5}', False),
        ('count-offset', b'count_at:usize = const() {"value":56}', b'count_at:usize = const() {"value":48}', False),
        ('count-step', b'one:u64 = const() {"value":1}', b'one:u64 = const() {"value":2}', False),
        ('state-offset', b'state_at:usize = const() {"value":74096}', b'state_at:usize = const() {"value":74095}', False),
        ('state-length', b'state_bytes:usize = const() {"value":9024}', b'state_bytes:usize = const() {"value":9023}', False),
        ('return-zero', b'  ret(status)\n', b'  zero_status:u64 = const() {"value":0}\n  ret(zero_status)\n', False),
        ('return-truncated', b'  ret(status)\n', b'  truncated:u32 = int.cast(status) {"mode":"wrap"}\n  widened:u64 = int.cast(truncated) {"mode":"wrap"}\n  ret(widened)\n', False),
        ('shape-error', b'invalid_status:u64 = const() {"value":18446744073709551594}', b'invalid_status:u64 = const() {"value":18446744073709551615}', True),
        ('missing-phase', b'phase_written:u32 = call(observations,phase_at,phase) {"function":"import_start_write_word"}', b'phase_written:u32 = const() {"value":0}', False),
        ('missing-count', b'count_written:u32 = call(observations,count_at,next) {"function":"import_start_write_word"}', b'count_written:u32 = const() {"value":0}', False),
    )
    result = []
    for name, old, new, malformed in rows:
        assert source.count(old) == 1
        changed = source.replace(old, new)
        assert changed != source
        result.append((name, changed, malformed))
    return result


def verify_saved(output):
    """Replay complete guarded roots and expectations without new native calls."""
    index = json.loads((output / 'roots/index.json').read_bytes())
    seen = set()
    counts = dict(original_calls=0, controlled_calls=0, normal_returning_controls=0)

    def read(row):
        entry = index[row['sha256']]
        assert entry['bytes'] == row['bytes']
        path = Path(entry['compressed']['path'])
        assert identity(path) == entry['compressed']
        raw = gzip.decompress(path.read_bytes())
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
        seen.add(row['sha256'])
        return raw

    count = 0
    with gzip.open(output / 'trace.jsonl.gz', 'rt') as stream, (output / 'attempts.jsonl').open() as journal:
        for line in stream:
            row = json.loads(line)
            assert row['index'] == count
            attempted, returned = json.loads(next(journal)), json.loads(next(journal))
            assert attempted == {**row['attempt'], 'stage': 'before_call'}
            assert returned == dict(stage='returned', attempt=count, name=row['name'],
                                    result=row['actual'], after=row['after'], observed=row['observed'])
            before_guarded = [read(item) for item in row['before']]
            after = [read(item) for item in row['after']]
            for roots in (before_guarded, after):
                for raw, size in zip(roots, SIZES, strict=True):
                    assert len(raw) == size + 64
                    assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
            before = [raw[32:-32] for raw in before_guarded]
            configuration = dict(row['configuration'])
            if 'payloads' in configuration:
                configuration['payloads'] = [read(item) for item in configuration['payloads']]
            status, wanted, boundary = prediction(before, row['lengths'], configuration, row['pointers'])
            expected = [Root.guarded(raw) for raw in wanted]
            assert status == row['expected']
            assert expected == [read(item) for item in row['expected_roots']]
            matches = row['actual'] == status and after == expected and row['observed'] == boundary
            assert matches is (not row['rejected_control'])
            assert row['attempt'] == dict(attempt=count, name=row['name'], lengths=row['lengths'],
                before=row['before'], configuration=row['configuration'], pointers=row['pointers'],
                expected_result=status, library=row['library'], rejected_control=row['rejected_control'])
            key = 'normal_returning_controls' if row['rejected_control'] else (
                'controlled_calls' if configuration['kind'] == 'controlled' else 'original_calls')
            counts[key] += 1
            count += 1
        assert next(journal, None) is None
    assert seen == set(index)
    return dict(status='PASS', cases=count, **counts, retained_blobs=len(seen),
                complete_root_bytes_replayed=sum(SIZES) * count, guard_bytes_replayed=192 * count,
                new_native_executions=0, new_guest_executions=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), runtime_qualified=False,
        guest_executions=0, full_linux_acceptance='HOLD', original_calls=0, controlled_calls=0,
        normal_returning_controls=0, actual_native_entries=0, attempted_native_entries=0,
        rejected_controls=0, cases=[], controls=[], commands=[])
    stream = None
    try:
        built = native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report'] = identity(args.native_report)
        parser_abi = json.loads(ERRNO_BASIS[0].read_bytes())
        importer_abi = json.loads(ERRNO_BASIS[1].read_bytes())
        assert {'EIO_5', 'ENOENT_2', 'EINVAL_22'} <= set(parser_abi['errors'])
        assert importer_abi['result']['filesystem_failures'] == 'unchanged ext2 parser errno'
        assert importer_abi['result']['invalid'] == -22 and importer_abi['result']['busy_destination'] == -16
        report['errno_expectation_basis'] = dict(
            sources=[identity(path) for path in ERRNO_BASIS],
            invalid_filesystem_image=-5, malformed_request=-22, missing_directory_entry=-2,
            busy_destination=-16, expected_values_not_learned_from_native_results=True)
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        report['source_inputs'] = inputs
        tools = {name: identity(base.executable(name)) for name in
                 ('cc', 'ld', 'nm', 'mke2fs', 'debugfs', 'e2fsck')}
        tools['python'] = identity(Path(sys.executable).resolve())
        report['tools'] = tools

        def command(argv, *, pass_fds=()):
            argv = list(map(str, argv))
            completed = subprocess.run(argv, capture_output=True, timeout=60, pass_fds=pass_fds)
            prefix = output / ('command-' + str(len(report['commands'])))
            stdout, stderr = prefix.with_suffix('.stdout'), prefix.with_suffix('.stderr')
            stdout.write_bytes(completed.stdout)
            stderr.write_bytes(completed.stderr)
            report['commands'].append(dict(argv=argv, returncode=completed.returncode,
                                            stdout=identity(stdout), stderr=identity(stderr)))
            assert completed.returncode == 0 and not completed.stderr
            return completed.stdout

        observer = output / 'import-observer.o'
        command([tools['cc']['path'], '-std=c11', '-O2', '-fPIC', '-fno-stack-protector',
                 '-Wall', '-Wextra', '-Werror', '-c', DOUBLE, '-o', observer])
        observer_id = identity(observer)
        bindings = []
        loaded = []

        def link_control(caller, label):
            path = output / (label + '.so')
            paths = [Path(caller['path']), observer]
            hashes = [caller['object_sha256'], observer_id['sha256']]
            with sealed_objects(paths, hashes) as sealed:
                command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                         '-o', path, *sealed['paths']], pass_fds=sealed['descriptors'])
                verify_originals(paths, sealed['payloads'])
                sealed_receipt = dict(sha256=sealed['sha256'], seals=sealed['seals'])
            assert command([tools['nm']['path'], '-u', path]) == b''
            binding = native.text_bindings({native.EXPORT: caller}, path)
            record = dict(library=identity(path), caller=caller, caller_text_binding=binding,
                          observer=observer_id, sealed_link_inputs=sealed_receipt)
            bindings.append(record)
            handle = load_function(path, controlled=True)
            loaded.append(handle)
            return record, handle

        controlled_record, controlled = link_control(built['caller'], 'import-observer')
        original = load_function(built['shared_library']['path'])
        loaded.append(original)
        report.update(observer=observer_id, controlled_graph=controlled_record)
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        frozen = time.monotonic_ns()
        report.update(seed=identity(output / 'seed.bin'), frozen_monotonic_ns=frozen)
        blobs = Blobs(output / 'roots')
        stream = gzip.GzipFile(filename=str(output / 'trace.jsonl.gz'), mode='wb', mtime=0)
        report['status'] = 'RUNNING'
        native.write_json(output / 'report.json', report)

        def journal(row):
            with (output / 'attempts.jsonl').open('a') as saved:
                saved.write(json.dumps(row, sort_keys=True) + '\n')

        def initial(name, disk, request, count=0, *, state=None):
            startup = bytearray(hashlib.shake_256(seed + name.encode()).digest(SIZES[2]))
            put(startup, 16, 0x0102030405060708)
            put(startup, 56, count)
            if state is not None:
                assert len(state) == STATE_BYTES
                startup[STATE_AT:] = state
            return [bytes(disk), bytes(request), bytes(startup)]

        def invoke(name, before, configuration, *, lengths=SIZES, handle=None,
                   library=None, reject=False, roots=None):
            assert tuple(map(len, before)) == SIZES
            roots = [Root(raw) for raw in before] if roots is None else roots
            assert [root.read() for root in roots] == before
            ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner)) for root in roots)
            assert all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:]))
            pointers = [root.pointer for root in roots]
            controlled_call = configuration['kind'] == 'controlled'
            handle = handle or (controlled if controlled_call else original)
            library = library or (controlled_record['library'] if controlled_call else built['shared_library'])
            if controlled_call:
                handle[0].configure(*pointers, configuration['status'] & MASK)
            expected, wanted, boundary = prediction(before, lengths, configuration, pointers)
            saved_configuration = dict(configuration)
            if 'payloads' in saved_configuration:
                saved_configuration['payloads'] = [blobs.put(raw) for raw in configuration['payloads']]
            before_saved = [blobs.put(root.owner.raw) for root in roots]
            attempt = report['attempted_native_entries']
            report['attempted_native_entries'] += 1
            attempted = dict(attempt=attempt, name=name, lengths=list(lengths), before=before_saved,
                configuration=saved_configuration, pointers=pointers, expected_result=expected,
                library=library, rejected_control=reject)
            journal(dict(stage='before_call', **attempted))
            result = int(handle[1](*(value for root, size in zip(roots, lengths, strict=True)
                                     for value in (root.pointer, size))))
            observed = list(handle[0].observations()[:20]) if controlled_call else None
            after_saved = [blobs.put(root.owner.raw) for root in roots]
            journal(dict(stage='returned', attempt=attempt, name=name, result=result,
                         after=after_saved, observed=observed))
            report['actual_native_entries'] += 1
            actual = [root.read() for root in roots]
            matches = result == expected and actual == wanted and observed == boundary
            assert matches is (not reject), (name, result, expected, observed, boundary,
                [(i, next((j for j, (a, b) in enumerate(zip(got, want)) if a != b), None))
                 for i, (got, want) in enumerate(zip(actual, wanted)) if got != want])
            row = dict(index=len(report['cases']), name=name, attempt=attempted,
                actual=result, expected=expected, lengths=list(lengths), configuration=saved_configuration,
                before=before_saved, after=after_saved, expected_roots=[blobs.put(Root.guarded(raw)) for raw in wanted],
                pointers=pointers, observed=observed, library=library, rejected_control=reject)
            stream.write((json.dumps(row, sort_keys=True) + '\n').encode())
            stream.flush()
            key = 'normal_returning_controls' if reject else ('controlled_calls' if controlled_call else 'original_calls')
            report[key] += 1
            if reject:
                report['rejected_controls'] += 1
            report['cases'].append(dict(index=row['index'], name=name, actual=result, expected=expected,
                                        provider=configuration['kind'], rejected_control=reject))
            return actual, roots

        request = model.import_request('/vfs/alpha.bin', '/vfs/beta.bin')
        assert len(request) == SIZES[1]
        disk = hashlib.shake_256(seed + b'controlled-disk').digest(SIZES[0])
        for root_index, required in enumerate(SIZES):
            for length in (0, 1, required - 1, required + 1, MASK):
                lengths = list(SIZES)
                lengths[root_index] = length
                name = f'controlled-shape-{root_index}-{length}'
                invoke(name, initial(name, disk, request), dict(kind='controlled', status=MASK), lengths=lengths)
            lengths = list(SIZES)
            lengths[root_index] = required - 1
            name = f'original-shape-{root_index}'
            invoke(name, initial(name, disk, request, state=bytes(STATE_BYTES)),
                   dict(kind='original', status=-22), lengths=lengths)
        invoke('all-shapes-invalid', initial('all-shapes-invalid', disk, request),
               dict(kind='controlled', status=1 << 63), lengths=(0, 0, 0))
        for status in (0, 1, 2, (1 << 32) - 1, 1 << 32, 1 << 63, MASK - 21, MASK, 0x12345678abcdef01):
            for count in (0, 1, MASK - 1, MASK):
                name = f'controlled-status-{status}-count-{count}'
                invoke(name, initial(name, disk, request, count), dict(kind='controlled', status=status))
        # The existing ext2 ABI assigns EIO to invalid image metadata, including
        # an absent superblock magic. Malformed request shape remains EINVAL.
        invoke('original-zero-image', initial('original-zero-image', bytes(SIZES[0]), request, state=bytes(STATE_BYTES)),
               dict(kind='original', status=-5))

        fixture_rows = []
        for block_size, inode_size in ((1024, 128), (2048, 256), (4096, 128)):
            directory = output / f'ext2-{block_size}'
            fixture = fixtures.generate_image(directory, block_size, inode_size, 1,
                frozen_monotonic_ns=frozen, block_count=SIZES[0] // block_size)
            manifest = identity(directory / 'manifest.json')
            fixture_rows.append(manifest)
            raw = Path(fixture['image']).read_bytes()
            assert len(raw) == SIZES[0] and sha(raw) == fixture['image_sha256']
            payloads = [Path(fixture['files'][name]['payload_path']).read_bytes()
                        for name in ('/vfs/alpha.bin', '/vfs/beta.bin')]
            success = dict(kind='original', status=0, payloads=payloads)
            for count in (0, 1, MASK - 1, MASK):
                name = f'original-ext2-{block_size}-count-{count}'
                after, roots = invoke(name, initial(name, raw, request, count, state=bytes(STATE_BYTES)), success)
                if count == 0:
                    invoke(name + '-repeat', after, dict(kind='original', status=-16), roots=roots)
            for offset in (0, STATE_BYTES - 1):
                name = f'original-busy-{block_size}-{offset}'
                state = bytearray(STATE_BYTES)
                state[offset] = 1
                invoke(name, initial(name, raw, request, state=state), dict(kind='original', status=-16))
            corrupted = bytearray(raw)
            corrupted[1080:1082] = bytes(2)
            name = f'original-bad-magic-{block_size}'
            invoke(name, initial(name, corrupted, request, state=bytes(STATE_BYTES)), dict(kind='original', status=-5))
            corrupted_request = bytearray(request)
            put(corrupted_request, 16, 2)
            name = f'original-bad-request-{block_size}'
            invoke(name, initial(name, raw, corrupted_request, state=bytes(STATE_BYTES)), dict(kind='original', status=-22))
            absent = model.import_request('/vfs/xxxxx.bin', '/vfs/beta.bin')
            assert len(absent) == SIZES[1]
            name = f'original-missing-file-{block_size}'
            invoke(name, initial(name, raw, absent, state=bytes(STATE_BYTES)), dict(kind='original', status=-2))
        report['fixtures'] = fixture_rows

        objects = output / 'control-objects'
        objects.mkdir()
        for label, source, malformed in control_sources():
            caller = native.unified.strict.compile_twice(Path(built['compilers']['compact']['path']),
                                                         objects, label, source)
            assert caller['abi'] == built['caller']['abi']
            assert caller['object_sha256'] != built['caller']['object_sha256']
            record, handle = link_control(caller, 'control-' + label)
            lengths = (SIZES[0] - 1, *SIZES[1:]) if malformed else SIZES
            name = 'control-' + label
            before = initial(name, disk, request, MASK)
            invoke(name, before, dict(kind='controlled', status=0xfedcba9876543210),
                   lengths=lengths, handle=handle, library=record['library'], reject=True)
            report['controls'].append(dict(name=name, source=identity(Path(caller['path']).with_suffix('.hepta')),
                caller=caller, graph=record, normal_return=True, rejected_by_independent_expectation=True))
        control_files = {path.name: identity(path) for path in sorted(objects.iterdir()) if path.is_file()}
        report['control_files'] = control_files
        stream.close()
        stream = None
        native.write_json(output / 'roots/index.json', blobs.records)
        replay = verify_saved(output)
        assert replay['cases'] == report['actual_native_entries'] == report['attempted_native_entries'] == len(report['cases'])
        for key in ('original_calls', 'controlled_calls', 'normal_returning_controls'):
            assert replay[key] == report[key]
        assert report['rejected_controls'] == report['normal_returning_controls'] == len(control_sources())
        for handle in loaded:
            handle[2]()
        native.verify(built)
        assert identity(args.native_report) == report['native_report'] and identity(observer) == observer_id
        for record in bindings:
            assert identity(record['library']['path']) == record['library']
            assert native.text_bindings({native.EXPORT: record['caller']}, record['library']['path']) == record['caller_text_binding']
        for name, row in inputs.items():
            assert identity(ROOT / name) == row and sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        for row in (*tools.values(), *control_files.values(), *fixture_rows, report['seed']):
            assert identity(row['path']) == row
        for row in report['commands']:
            assert identity(row['stdout']['path']) == row['stdout'] and identity(row['stderr']['path']) == row['stderr']
        report.update(status='PASS', original_provider_objects=1, admitted_native_objects=2,
            controlled_provider_execution_not_credited_as_originals=True,
            complete_root_bytes_compared=sum(SIZES) * report['actual_native_entries'],
            guard_bytes_compared_and_retained=192 * report['actual_native_entries'],
            independent_trace_readback=replay, trace=identity(output / 'trace.jsonl.gz'),
            blob_index=identity(output / 'roots/index.json'), attempts=identity(output / 'attempts.jsonl'),
            complete_loaded_native_text_reread=True, all_frozen_sources_tools_and_objects_reread=True,
            native_stack_requirement=built['stack']['required_stack_bytes'],
            same_source_old_frame_stack_requirement=built['legacy_stack']['required_stack_bytes'],
            fixed_stack_bytes=65536, actual_runtime_stack_proof_and_guest_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if stream is not None:
            stream.close()
        if 'blobs' in locals():
            native.write_json(output / 'roots/index.json', blobs.records)
        if (output / 'attempts.jsonl').is_file():
            report['attempts'] = identity(output / 'attempts.jsonl')
        native.write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'original_calls', 'controlled_calls',
        'normal_returning_controls', 'actual_native_entries', 'rejected_controls',
        'native_stack_requirement', 'same_source_old_frame_stack_requirement', 'guest_executions')}))


if __name__ == '__main__':
    main()
