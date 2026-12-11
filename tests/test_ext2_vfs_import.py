#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native ext2 import into the unchanged descriptor/read ownership graph."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import platform
import struct
import sys
import time

import ext2_fixture_support as base
import ext2_vfs_fixture_support as fixtures
import ext2_vfs_host_support as support

ROOT = Path(__file__).resolve().parents[1]
PREFIX, SUFFIX = b'\xa6' * 13, b'\x5a' * 19

class Buffer:
    def __init__(self, data):
        self.size = len(data)
        self.raw = C.create_string_buffer(PREFIX + data + SUFFIX, self.size + 32)
        self.pointer = C.addressof(self.raw) + len(PREFIX)

    def data(self):
        raw = self.raw.raw
        assert raw[:13] == PREFIX and raw[13 + self.size:] == SUFFIX
        return raw[13:13 + self.size]

class Harness:
    def __init__(self, functions, image, records, *, initial=None):
        self.functions, self.image, self.original = functions, Buffer(image), image
        self.state = Buffer(bytes(support.STATE_BYTES) if initial is None else initial)
        self.records = records
        self.calls = self.import_calls = self.owner_calls = self.file_bytes = 0
        self.errors = 0

    def record(self, row):
        self.calls += 1
        self.errors += int(row['result'] < 0)
        row.update(inputs_unchanged=True, external_canaries_unchanged=True,
                   entire_state_verified=True)
        self.records.write(json.dumps(row, sort_keys=True) + '\n')

    def import_files(self, label, request, *, expected=0, after=None,
                     state_extent=None, image_extent=None):
        before, query = self.state.data(), Buffer(request)
        extent = self.state.size if state_extent is None else state_extent
        image_size = self.image.size if image_extent is None else image_extent
        result = support.signed(self.functions['import'](
            self.image.pointer, image_size, query.pointer, query.size,
            self.state.pointer, extent))
        wanted = before if after is None else after
        assert result == expected, (label, result, expected)
        assert self.state.data() == wanted, (label, 'canonical state')
        assert query.data() == request and self.image.data() == self.original
        self.import_calls += 1
        self.record(dict(kind='import', label=label, result=result,
                         request_hex=request.hex(), image_bytes=image_size,
                         image_sha256=base.sha(self.original), state_extent=extent,
                         before_state_hex=before.hex(), after_state_hex=wanted.hex()))

    def owner(self, row):
        assert self.state.data() == row['before_state'], (row['label'], 'prior native state')
        query, user = Buffer(row['request']), Buffer(row['user'])
        native = self.functions[row['provider']](query.pointer, query.size,
                    user.pointer, user.size, self.state.pointer, row['state_extent'])
        native = C.c_int32(native).value
        assert native == row['expected_native_return'], (row['label'], native, row['expected_native_return'])
        assert query.data() == row['request']
        assert user.data() == row['expected_user'], (row['label'], 'user or reply output')
        assert self.state.data() == row['expected_state'], (row['label'], 'entire canonical state')
        result = (support.signed(struct.unpack_from('<Q', user.data())[0])
                  if row['kind'] in ('dup', 'close', 'seek') else native)
        assert result == row['expected_result']
        self.owner_calls += 1
        self.file_bytes += row['file_bytes_compared']
        self.record(dict(kind=row['kind'], label=row['label'], result=result,
                         native_return=native, provider=row['provider'],
                         request_hex=row['request'].hex(), state_extent=row['state_extent'],
                         before_state_hex=row['before_state'].hex(),
                         after_state_hex=row['expected_state'].hex(),
                         before_user_hex=row['user'].hex(), after_user_hex=row['expected_user'].hex(),
                         file_bytes_compared=row['file_bytes_compared']))

    def totals(self):
        assert self.image.data() == self.original
        return dict(native_calls=self.calls, import_calls=self.import_calls,
                    owner_calls=self.owner_calls, refusal_calls=self.errors,
                    file_bytes_compared=self.file_bytes)

def campaign(functions, manifest, records):
    image = Path(manifest['image']).read_bytes()
    def payload(path):
        return Path(manifest['files'][path]['payload_path']).read_bytes()
    totals, cases = [], []
    pairs = [('/vfs/alpha.bin', '/vfs/beta.bin'),
             ('/vfs/sparse.bin', '/vfs/empty'),
             ('/vfs/empty', '/tiny.txt'), ('/empty', '/vfs/empty')]
    for number, (first_path, second_path) in enumerate(pairs):
        first, second = payload(first_path), payload(second_path)
        query = support.import_request(first_path, second_path)
        h = Harness(functions, image, records)
        h.import_files('import-pair-' + str(number), query,
                       after=support.imported_state(first, second))
        h.import_files('repeat-import-before-open-' + str(number), query, expected=-16)
        if number == 0:
            operations = support.scenario(first, second)
        else:
            model, operations = support.imported_model(first, second), []
            for index, (kind, args) in enumerate([
                    ('open', dict(inode=1)), ('read', dict(fd=0, count=4096)),
                    ('read', dict(fd=0, count=31, output_at=7)),
                    ('open', dict(inode=2)), ('read', dict(fd=1, count=4096)),
                    ('pread', dict(fd=0, count=19, offset=1021, output_at=5)),
                    ('close', dict(fd=0)), ('close', dict(fd=1))]):
                operations.append(support.operation(model, kind, label='pair-' + str(number) + '-' + str(index), **args))
        for row in operations:
            h.owner(row)
        h.import_files('repeat-import-after-close-' + str(number), query, expected=-16)
        row = dict(first_path=first_path, second_path=second_path,
                   imported_payload_bytes=len(first) + len(second), **h.totals())
        totals.append(row)
        cases.append(row)
    valid = support.import_request('/vfs/alpha.bin', '/vfs/beta.bin')
    refusals = []
    for side in (0, 1):
        for path, error in [('/absent', -2), ('/vfs', -21),
                            ('/vfs/oversize.bin', -27), ('/vfs/link', -40)]:
            paths = ['/vfs/alpha.bin', '/vfs/beta.bin']
            paths[side] = path
            refusals.append(('file-' + str(side) + path, support.import_request(*paths), error))
    refusals += [('same-inode', support.import_request('/vfs/alpha.bin', '/vfs/alpha.bin'), -22),
                 ('same-inode-different-path', support.import_request('/vfs/alpha.bin', '/vfs/./alpha.bin'), -22),
                 ('request-trailing-byte', valid + b'X', -22),
                 ('request-truncated', valid[:-1], -22),
                 ('request-empty', b'', -22),
                 ('relative-path', support.import_request('vfs/alpha.bin', '/vfs/beta.bin'), -22)]
    first_bytes = struct.unpack_from('<Q', valid)[0]
    for packet_at in (16, 16 + first_bytes):
        for field, value in ((0, 0), (8, 1), (16, 1)):
            bad = bytearray(valid)
            struct.pack_into('<Q', bad, packet_at + field, value)
            refusals.append(('query-header-' + str(packet_at) + '-' + str(field), bytes(bad), -22))
    for length in (0, 32, 4129, support.MASK):
        bad = bytearray(valid)
        struct.pack_into('<Q', bad, 0, length)
        refusals.append(('first-length-' + str(length), bytes(bad), -22))
    h = Harness(functions, image, records)
    for label, query, expected in refusals:
        h.import_files(label, query, expected=expected)
    for extent in (0, 8992, 9023, 9025):
        h.import_files('state-extent-' + str(extent), valid, expected=-22, state_extent=extent)
    h.import_files('zero-image-extent', valid, expected=-5, image_extent=0)
    totals.append(h.totals())
    for at in (0, 384, 784, 4896, 9023):
        initial = bytearray(support.STATE_BYTES)
        initial[at] = 1
        h = Harness(functions, image, records, initial=bytes(initial))
        h.import_files('busy-before-image-' + str(at), valid, expected=-16, image_extent=0)
        totals.append(h.totals())
    assert Path(manifest['image']).read_bytes() == image
    return dict(block_size=manifest['block_size'], revision=manifest['revision'],
                inode_size=manifest['inode_size'], image_sha256=base.sha(image),
                cases=cases, imported_payload_bytes=sum(row.get('imported_payload_bytes', 0) for row in totals),
                **{key: sum(row[key] for row in totals) for key in
                   ('native_calls', 'import_calls', 'owner_calls', 'refusal_calls', 'file_bytes_compared')})

def source_inputs():
    paths = {Path(__file__).resolve(), ROOT / 'tests/test_ext2_readonly.py',
             ROOT / 'src/ext2_vfs_import.hepta', ROOT / 'src/ext2_readonly.hepta',
             ROOT / 'compatibility/ext2-vfs-import-abi.json',
             ROOT / 'compatibility/ext2-readonly-abi.json',
             ROOT / 'compatibility/hia-link-views-toolchain-lock.json',
             ROOT / 'compatibility/hia-link-subviews-toolchain-lock.json'}
    paths.update(ROOT / path for path, _ in support.PROVIDERS.values())
    for module in tuple(sys.modules.values()):
        name = getattr(module, '__file__', None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(ROOT) and path.suffix == '.py':
                paths.add(path)
    return {str(path.relative_to(ROOT)): path.read_bytes() for path in sorted(paths)}

def main():
    if sys.flags.optimize:
        raise SystemExit("Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True,
                        help='Pinned link-views compiler directory for original VFS owners')
    parser.add_argument('--subviews-compiler-dir', type=Path, required=True,
                        help='Pinned link-subviews compiler directory for importer')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert platform.machine() in ('x86_64', 'amd64') and C.sizeof(C.c_void_p) == 8
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    frozen = source_inputs()
    for relative, data in frozen.items():
        path = output / 'source-inputs' / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    report = dict(schema='heptakernel.ext2-vfs-host.v1', status='FAIL',
                  source_inputs={name: base.sha(data) for name, data in frozen.items()},
                  fixture_source='independent e2fsprogs mke2fs/debugfs files',
                  actual_native_importer=True, original_native_vfs_owners=True,
                  persistent_native_canonical_state=True,
                  python_descriptor_routing=False, host_mounts=0,
                  actual_syscall_entry=False, actual_device_io=False,
                  bounded_resident_import=True, demand_ext2_backend=False,
                  readonly_mount_established=False, concurrent_ownership_established=False,
                  full_linux_acceptance='HOLD')
    run_campaign(args, output, frozen, report)

def run_campaign(args, output, frozen, report):
    try:
        functions, build = support.build_objects(args.compiler_dir, args.subviews_compiler_dir,
                                                 output / 'native')
        report['build'] = build
        frozen_time = time.monotonic_ns()
        report['native_frozen_monotonic_ns'] = frozen_time
        results, manifests = [], []
        trace = output / 'native-calls.jsonl.gz'
        with gzip.open(trace, 'wt', encoding='utf-8') as records:
            for bs, inode, rev in ((1024, 128, 0), (1024, 128, 1),
                                   (2048, 256, 1), (4096, 256, 1)):
                label = 'ext2-' + str(bs) + '-i' + str(inode) + '-r' + str(rev)
                manifest = fixtures.generate_image(output / label, bs, inode, rev,
                             frozen_monotonic_ns=frozen_time, block_count=4194304 // bs)
                manifests.append(str(output / label / 'manifest.json'))
                results.append(campaign(functions, manifest, records))
        for relative, data in frozen.items():
            assert (ROOT / relative).read_bytes() == data, ('source changed during qualification', relative)
        report.update(status='PASS', geometries=results, fixture_manifests=manifests,
                      records=dict(path=str(trace), bytes=trace.stat().st_size,
                                   sha256=base.sha(trace.read_bytes())),
                      source_hash_reread_unchanged=True,
                      all_fixture_bytes_authored_after_native_freeze=True,
                      every_call_exact_state_and_output_checked=True)
        for key in ('native_calls', 'import_calls', 'owner_calls', 'refusal_calls',
                    'file_bytes_compared', 'imported_payload_bytes'):
            report[key] = sum(row[key] for row in results)
    except BaseException as exc:
        report['failure'] = type(exc).__name__ + ': ' + str(exc)
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in
          ('status', 'native_calls', 'import_calls', 'owner_calls', 'refusal_calls',
           'file_bytes_compared', 'imported_payload_bytes', 'full_linux_acceptance')}, sort_keys=True))

if __name__ == '__main__':
    main()
