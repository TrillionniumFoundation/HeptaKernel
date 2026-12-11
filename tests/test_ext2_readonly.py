#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify compiled HIA ext2 reads against independent e2fsprogs disk images."""
from __future__ import annotations

import argparse
import ctypes
import json
import mmap
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import time

import ext2_fixture_support as fixtures

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import bootstrap_hia_link_views as bootstrap

MASK = (1 << 64) - 1
CANARY = b'\xa7'
HEADER = struct.Struct('<4Q')
STAT = struct.Struct('<6Q')
SOURCE = ROOT / 'src/ext2_readonly.hepta'


def request(path, op=0, offset=0, count=0):
    path = path.encode() if isinstance(path, str) else path
    return HEADER.pack(op, offset, count, len(path)) + path


def negative(errno):
    return (-errno) & MASK


def bind(shared):
    library = ctypes.CDLL(str(Path(shared).resolve()))
    function = library.f0
    function.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
    function.restype = ctypes.c_uint64
    function._library = library
    return function


class Harness:
    def __init__(self, function, image, observations):
        self.function = function
        self.original = image
        self.image = ctypes.create_string_buffer(CANARY * 16 + image + CANARY * 16,
                                                 len(image) + 32)
        self.observations = observations
        self.calls = 0
        self.bytes_compared = 0
        self.stat_bytes_compared = 0

    def call(self, label, req, capacity, *, expected=None, errno=None,
             any_error=False):
        source = ctypes.create_string_buffer(CANARY * 7 + req + CANARY * 11,
                                             len(req) + 18)
        output = ctypes.create_string_buffer(CANARY * (capacity + 32), capacity + 32)
        before = self.image.raw
        result = self.function(ctypes.addressof(self.image) + 16, len(self.original),
                               ctypes.addressof(source) + 7, len(req),
                               ctypes.addressof(output) + 13, capacity)
        if errno is not None or any_error:
            assert result >= (1 << 63), (label, 'non-error result', result)
            if errno is not None:
                assert result == negative(errno), (label, result, negative(errno))
            want = CANARY * (capacity + 32)
        else:
            assert expected is not None
            assert result == len(expected), (label, result, len(expected))
            assert len(expected) <= capacity
            want = CANARY * 13 + expected + CANARY * (capacity + 19 - len(expected))
            self.bytes_compared += len(expected)
            if HEADER.unpack_from(req)[0] == 0:
                self.stat_bytes_compared += len(expected)
        assert output.raw == want, (label, 'output or canary mismatch')
        assert source.raw == CANARY * 7 + req + CANARY * 11, (label, 'request mutation')
        assert self.image.raw == before, (label, 'image mutation')
        self.calls += 1
        self.observations.append(dict(label=label, request_hex=req.hex(),
                                      output_capacity=capacity, result=result,
                                      output_sha256=fixtures.sha(output.raw),
                                      exact_expected_bytes=(len(expected)
                                                            if expected is not None else 0),
                                      inputs_unchanged=True, canaries_unchanged=True))


def native_build(output, compiler_dir):
    output.mkdir()
    compiler_identity = bootstrap.validate_compiler(compiler_dir)
    compiler = (compiler_dir / 'compiler').resolve()
    records = []
    source = SOURCE.read_bytes()
    (output / 'compiler-input.hepta').write_bytes(source)
    tools = {name: Path(shutil.which(name) or name).resolve()
             for name in ('ld', 'objcopy', 'nm')}
    tools['compiler'] = compiler
    for path in tools.values():
        assert path.is_file(), path
    objects = []
    for index in range(2):
        result = subprocess.run([str(compiler)], input=source, capture_output=True,
                                env={'PATH': ''}, timeout=180)
        (output / ('compile-' + str(index) + '.stderr')).write_bytes(result.stderr)
        obj = output / ('native-' + str(index) + '.o')
        obj.write_bytes(result.stdout)
        records.append(dict(argv=[str(compiler)], environment={'PATH': ''},
                            exit=result.returncode, stdin_sha256=fixtures.sha(source),
                            stdout_sha256=fixtures.sha(result.stdout),
                            stderr_sha256=fixtures.sha(result.stderr)))
        (output / 'compile-commands.json').write_text(json.dumps(records, indent=2) + '\n')
        assert result.returncode == 0 and result.stdout.startswith(b'\x7fELF'), result.stderr
        objects.append(result.stdout)
    assert objects[0] == objects[1], 'Native compiler outputs differ'
    undefined = fixtures.command(output, 'undefined', [tools['nm'], '-u', output / 'native-0.o'], records)
    assert not undefined.strip(), undefined
    shared = output / 'ext2_readonly.so'
    fixtures.command(output, 'link', [tools['ld'], '-shared', '-z', 'noexecstack',
                     '-o', shared, output / 'native-0.o'], records)
    for name, path in [('object', output / 'native-0.o'), ('shared', shared)]:
        fixtures.command(output, 'text-' + name, [tools['objcopy'], '-O', 'binary',
                         '-j', '.text', path, output / (name + '.text')], records)
    object_text, shared_text = (output / 'object.text').read_bytes(), (output / 'shared.text').read_bytes()
    assert object_text and object_text == shared_text
    assert SOURCE.read_bytes() == source
    frozen = time.monotonic_ns()
    receipt = dict(compiler=compiler_identity, source_sha256=fixtures.sha(source),
                   object_sha256=fixtures.sha(objects[0]), shared_sha256=fixtures.sha(shared.read_bytes()),
                   text_sha256=fixtures.sha(object_text), text_bytes=len(object_text),
                   identical_compiles=2, empty_path_compiles=2,
                   no_undefined_symbols=True, linked_text_unchanged=True,
                   frozen_monotonic_ns=frozen,
                   tools={name: dict(path=str(path), sha256=fixtures.sha(path.read_bytes()))
                          for name, path in tools.items()}, commands=records)
    (output / 'build-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return shared, receipt


def ordinary_campaign(function, manifest, observations):
    raw = Path(manifest['image']).read_bytes()
    h = Harness(function, raw, observations)
    bs = manifest['block_size']
    for path, words in manifest['metadata'].items():
        if path == '/link':
            continue
        h.call('stat:' + path, request(path), 64, expected=STAT.pack(*words))
    for path, row in manifest['files'].items():
        payload = Path(row['payload_path']).read_bytes()
        if path == '/double.bin':
            boundary = (12 + bs // 4) * bs
            h.call('double-tier-read', request(path, 1, boundary, 17), 17,
                   expected=payload[boundary:boundary + 17])
            h.call('single-double-boundary-read',
                   request(path, 1, boundary - 7, 21), 32,
                   expected=payload[boundary - 7:boundary + 14])
            continue
        windows = {(0, 0), (0, 1), (0, len(payload) + 7),
                   (len(payload), 32), (len(payload) + 7, 32),
                   (bs - 5, 19), (11 * bs - 5, 31),
                   (12 * bs + 3, bs + 5), (max(0, len(payload) - 17), 31)}
        if path == '/sparse.bin':
            windows.add((2 * bs + bs // 2, 3 * bs))
        for offset, count in sorted(windows):
            h.call('pread:' + path + ':' + str(offset) + ':' + str(count),
                   request(path, 1, offset, count), count + 19,
                   expected=payload[offset:offset + count])
    for label, req, cap, errno in [
        ('missing-stat', request('/missing'), 48, 2),
        ('missing-read', request('/missing', 1, 0, 0), 0, 2),
        ('directory-read', request('/nested', 1, 0, 8), 8, 21),
        ('symlink', request('/link'), 48, 40),
        ('non-directory-component', request('/tiny.txt/child'), 48, 20),
        ('file-trailing-slash', request('/tiny.txt/'), 48, 20),
        ('relative-path', request('tiny.txt'), 48, 22),
        ('embedded-nul', request(b'/ti\x00ny.txt'), 48, 22),
        ('empty-path', request(b''), 48, 22),
        ('long-component', request(b'/' + b'a' * 256), 48, 36),
        ('long-path', request(b'/' * 4097), 48, 36),
        ('unknown-operation', request('/', 2), 48, 22),
        ('stat-offset', request('/', 0, 1), 48, 22),
        ('stat-count', request('/', 0, 0, 1), 48, 22),
        ('stat-short-output', request('/'), 47, 22),
        ('pread-short-output', request('/tiny.txt', 1, 0, 64), 63, 22),
        ('large-count', request('/tiny.txt', 1, 0, 1048577), 48, 22),
    ]:
        h.call(label, req, cap, errno=errno)
    for length in (0, 1, 7, 8, 23, 24, 31, 32):
        h.call('short-request:' + str(length), request('/')[:length], 48, any_error=True)
    h.call('request-trailing-byte', request('/') + b'!', 48, errno=22)
    h.call('declared-path-overflow', HEADER.pack(0, 0, 0, MASK) + b'/', 48, any_error=True)
    h.call('maximum-signed-offset-eof', request('/tiny.txt', 1, (1 << 63) - 1, 32), 32, expected=b'')
    h.call('negative-signed-offset', request('/tiny.txt', 1, MASK, 32), 32, errno=22)
    assert Path(manifest['image']).read_bytes() == raw
    return h.calls, h.bytes_compared, h.stat_bytes_compared


def malformed_campaign(function, manifest, observations):
    original = Path(manifest['image']).read_bytes()
    bs = manifest['block_size']
    inode_size = manifest['inode_size']
    ipg = manifest['inodes_per_group']
    blocks = struct.unpack_from('<I', original, 1028)[0]
    group_table = (2 if bs == 1024 else 1) * bs

    def inode_offset(number):
        group, index = divmod(number - 1, ipg)
        table = struct.unpack_from('<I', original, group_table + group * 32 + 8)[0]
        return table * bs + index * inode_size

    calls = 0

    def changed(label, offset, packed, req=None, errno=None):
        nonlocal calls
        modified = bytearray(original)
        modified[offset:offset + len(packed)] = packed
        h = Harness(function, bytes(modified), observations)
        h.call(label, req or request('/tiny.txt', 1, 0, 32), 4 * bs,
               errno=errno, any_error=errno is None)
        calls += h.calls

    changed('invalid-magic', 1024 + 56, b'\x00\x00', errno=5)
    changed('unsupported-incompat-feature', 1024 + 96, struct.pack('<I', 0x40), errno=95)
    changed('unclean-filesystem', 1024 + 58, b'\x00\x00', errno=95)
    changed('unsupported-revision', 1024 + 76, struct.pack('<I', 2), errno=95)
    changed('zero-inodes-per-group', 1024 + 40, bytes(4), errno=5)
    changed('filesystem-beyond-image', 1024 + 4, struct.pack('<I', blocks + 1), errno=5)
    if manifest['revision'] == 1:
        changed('invalid-inode-size', 1024 + 88, struct.pack('<H', 129), errno=5)
    payload_inode = manifest['metadata']['/nested/deeper/payload.bin'][0]
    payload_at = inode_offset(payload_inode)
    payload_group, payload_index = divmod(payload_inode - 1, ipg)
    inode_bitmap = struct.unpack_from('<I', original, group_table + payload_group * 32 + 4)[0]
    allocation_at = inode_bitmap * bs + payload_index // 8
    changed('unallocated-selected-inode', allocation_at,
            bytes([original[allocation_at] & ~(1 << (payload_index % 8))]),
            request('/nested/deeper/payload.bin', 1, 0, 32), errno=5)
    first_data = struct.unpack_from('<I', original, 1024 + 20)[0]
    blocks_per_group = struct.unpack_from('<I', original, 1024 + 32)[0]
    data_block = struct.unpack_from('<I', original, payload_at + 40)[0]
    data_group, data_index = divmod(data_block - first_data, blocks_per_group)
    block_bitmap = struct.unpack_from('<I', original, group_table + data_group * 32)[0]
    block_allocation_at = block_bitmap * bs + data_index // 8
    changed('unallocated-selected-data-block', block_allocation_at,
            bytes([original[block_allocation_at] & ~(1 << (data_index % 8))]),
            request('/nested/deeper/payload.bin', 1, 0, 32), errno=5)
    changed('invalid-direct-block', payload_at + 40, struct.pack('<I', blocks + 7),
            request('/nested/deeper/payload.bin', 1, 0, 32), errno=5)
    changed('invalid-single-indirect-preflight', payload_at + 88, struct.pack('<I', blocks + 7),
            request('/nested/deeper/payload.bin', 1, 11 * bs, 2 * bs), errno=5)
    root_at = inode_offset(2)
    root_block = struct.unpack_from('<I', original, root_at + 40)[0]
    changed('zero-directory-record-length', root_block * bs + 4, bytes(2), errno=5)
    position = root_block * bs
    last_entry = position
    while position < (root_block + 1) * bs:
        last_entry = position
        record_bytes = struct.unpack_from('<H', original, position + 4)[0]
        assert record_bytes >= 8 and record_bytes % 4 == 0
        position += record_bytes
    assert position == (root_block + 1) * bs
    changed('late-invalid-directory-record', last_entry + 4, bytes(2), errno=5)
    changed('indexed-directory-inode', root_at + 32, struct.pack('<I', 0x1000), errno=95)
    for length in (0, 1023, 1024, 2047, len(original) - 1):
        h = Harness(function, original[:length], observations)
        h.call('truncated-image:' + str(length), request('/'), 48, any_error=True)
        calls += h.calls
    return calls


def size_feature_campaign(function, manifest, observations):
    """Check the e2fsprogs LARGE_FILE boundary independently of block mapping."""
    original = Path(manifest['image']).read_bytes()
    bs, ipg, inode_size = (manifest[key] for key in
                          ('block_size', 'inodes_per_group', 'inode_size'))
    words = manifest['metadata']['/tiny.txt']
    group, index = divmod(words[0] - 1, ipg)
    descriptors = (2 if bs == 1024 else 1) * bs
    table = struct.unpack_from('<I', original, descriptors + group * 32 + 8)[0]
    inode_at = table * bs + index * inode_size
    calls = compared = 0
    cases = [(0x7fffffff, 0, 1, None), (0x80000000, 0, 1, 5),
             (0x80000000, 0, 3, None), (0, 1, 1, 5),
             (0, 1, 3, None), (0, 0x80000000, 3, 5)]
    for low, high, ro_features, errno in cases:
        image = bytearray(original)
        struct.pack_into('<I', image, inode_at + 4, low)
        struct.pack_into('<I', image, inode_at + 108, high)
        struct.pack_into('<I', image, 1024 + 100, ro_features)
        h = Harness(function, bytes(image), observations)
        stat_words = list(words)
        stat_words[2] = (high << 32) | low
        label = 'size-feature:' + ':'.join(map(str, (low, high, ro_features)))
        h.call(label, request('/tiny.txt'), 64, errno=errno,
               expected=STAT.pack(*stat_words) if errno is None else None)
        calls += h.calls
        compared += h.bytes_compared
    return calls, compared


class Guarded:
    def __init__(self, contents, readonly=False):
        self.length = len(contents)
        self.page = mmap.PAGESIZE
        self.size = ((self.length + 32 + self.page - 1) // self.page + 1) * self.page
        self.memory = mmap.mmap(-1, self.size, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.base = ctypes.addressof(ctypes.c_char.from_buffer(self.memory))
        self.pointer = self.base + self.size - self.page - self.length
        ctypes.memmove(self.pointer - 32, CANARY * 32 + contents, self.length + 32)
        self.protect = ctypes.CDLL(None, use_errno=True).mprotect
        self.protect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.protect.restype = ctypes.c_int
        assert self.protect(self.base + self.size - self.page, self.page, 0) == 0
        if readonly:
            assert self.protect(self.base, self.size - self.page, mmap.PROT_READ) == 0

    def close(self):
        self.memory.close()


def guard_child(shared, image_path, output):
    function = bind(shared)
    image_bytes = Path(image_path).read_bytes()
    count = 0
    cases = [
        (b'', request('/'), 48, True),
        (image_bytes[:1024], request('/'), 48, True),
        (image_bytes, b'', 48, True),
        (image_bytes, request('/')[:31], 48, True),
        (image_bytes, request('/'), 47, True),
        (image_bytes, request('/tiny.txt', 1, 0, 16), 15, True),
        (image_bytes, request('/tiny.txt', 1, 0, 16), 16, False),
    ]
    for image, req, capacity, error in cases:
        buffers = [Guarded(image, True), Guarded(req, True), Guarded(CANARY * capacity)]
        try:
            result = function(*(value for item in buffers for value in (item.pointer, item.length)))
            assert (result >= (1 << 63)) == error, (count, result)
            if not error:
                assert result == 16
            for item in buffers:
                assert ctypes.string_at(item.pointer - 32, 32) == CANARY * 32
            if error:
                assert ctypes.string_at(buffers[2].pointer, capacity) == CANARY * capacity
        finally:
            for item in buffers:
                item.close()
        count += 1
    Path(output).write_text(json.dumps(dict(status='PASS', calls=count,
                              read_only_inputs=True, inaccessible_suffix_pages=True)) + '\n')


def main():
    if sys.flags.optimize:
        raise SystemExit("Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--guard-child', nargs=3, metavar=('SHARED', 'IMAGE', 'REPORT'))
    args = parser.parse_args()
    if args.guard_child:
        guard_child(*args.guard_child)
        return 0
    if args.compiler_dir is None or args.output is None:
        parser.error('--compiler-dir and --output are required')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.ext2-readonly-host.v1', status='FAIL',
                  full_linux_acceptance='HOLD', real_mounts=0,
                  environment=dict(platform=platform.platform(), python=sys.version))
    report_path = output / 'report.json'
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    source_paths = [SOURCE, ROOT / 'compatibility/ext2-readonly-abi.json',
                    ROOT / 'compatibility/hia-link-views-toolchain-lock.json',
                    Path(__file__).resolve(), Path(fixtures.__file__).resolve(),
                    Path(bootstrap.__file__).resolve(), ROOT / 'tools/ext2_readonly.mk']
    snapshots = {str(path.relative_to(ROOT)): path.read_bytes() for path in source_paths}
    for path, data in snapshots.items():
        destination = output / 'source-inputs' / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
    observations = []
    try:
        shared, receipt = native_build(output / 'native', args.compiler_dir.resolve())
        report['build'] = receipt
        function = bind(shared)
        fixtures_used = []
        total_calls = total_bytes = total_stat_bytes = size_feature_calls = 0
        for block_size, inode_size, revision in [(1024, 128, 0), (1024, 256, 1),
                                                (2048, 128, 1), (4096, 256, 1)]:
            label = 'b' + str(block_size) + '-i' + str(inode_size) + '-r' + str(revision)
            manifest = fixtures.generate_image(output / label, block_size, inode_size, revision,
                         frozen_monotonic_ns=receipt['frozen_monotonic_ns'])
            observations.append(dict(fixture=label, image_sha256=manifest['image_sha256']))
            calls, compared, stat_compared = ordinary_campaign(function, manifest, observations)
            total_calls += calls + malformed_campaign(function, manifest, observations)
            total_bytes += compared
            total_stat_bytes += stat_compared
            if block_size == 1024 and revision == 1:
                added_calls, added_stat = size_feature_campaign(function, manifest, observations)
                total_calls += added_calls
                size_feature_calls += added_calls
                total_bytes += added_stat
                total_stat_bytes += added_stat
            fixtures_used.append(manifest)
        guard_records = []
        guard_report = output / 'guard-report.json'
        fixtures.command(output, 'guard-process', [sys.executable, '-B', Path(__file__).resolve(),
                         '--guard-child', shared, fixtures_used[0]['image'], guard_report], guard_records)
        guard = json.loads(guard_report.read_text())
        assert guard['status'] == 'PASS'
        for path, data in snapshots.items():
            assert (ROOT / path).read_bytes() == data, ('Source changed during qualification', path)
        assert fixtures.sha(shared.read_bytes()) == receipt['shared_sha256']
        report.update(status='PASS', native_calls=total_calls + guard['calls'],
                      exact_file_bytes_compared=total_bytes - total_stat_bytes,
                      exact_stat_bytes_compared=total_stat_bytes,
                      exact_output_bytes_compared=total_bytes, guard_pages=guard,
                      size_feature_boundary_calls=size_feature_calls,
                      fixtures=[dict(manifest=str(Path(item['image']).parent / 'manifest.json'),
                                     image_sha256=item['image_sha256'], block_size=item['block_size'],
                                     inode_size=item['inode_size'], revision=item['revision'],
                                     inodes_per_group=item['inodes_per_group'],
                                     last_bulk_inode=item['metadata']['/bulk/file079'][0])
                                for item in fixtures_used],
                      source_identities={path: fixtures.sha(data) for path, data in snapshots.items()},
                      negative_result_output_mutation=False, input_mutation=False,
                      live_vfs_integration=False, device_io=False)
    except Exception as exc:
        report['error'] = repr(exc)
        raise
    finally:
        (output / 'observations.json').write_text(json.dumps(observations, indent=2) + '\n')
        report_path.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'native_calls',
                     'exact_file_bytes_compared', 'full_linux_acceptance')}, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
