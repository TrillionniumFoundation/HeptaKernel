#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native double/triple mapping on independently authored sparse ext2 files.

Requires a C compiler and e2fsprogs development headers/libraries. For a local
e2fsprogs build, set EXT2FS_CFLAGS to compiler include flags and EXT2FS_LIBS to
linker arguments (for example absolute libext2fs.a and libcom_err.a paths).
Defaults use installed headers and -lext2fs -lcom_err. CC selects a compiler
executable; MKE2FS, DEBUGFS and E2FSCK select the ordinary fixture tools.
The 4 KiB full pointer tree exceeds Linux's distinct maximum-file-size policy.
"""
from __future__ import annotations
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import shutil
import re
import shlex
import struct
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_ext2_readonly as native
import ext2_fixture_support as base
from hia_link_scalar_support import elf
import ext2_indirect_fixture_support as indirect_fixture

def load_checked(shared):
    library = C.CDLL(str(shared.resolve()))
    function = library.f0
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint64
    function._library = library
    image = elf(shared.read_bytes())
    text = image['sections']['.text']
    address = C.cast(function, C.c_void_p).value - image['symbols']['f0']['value']
    actual = C.string_at(address + text['address'], text['size'])
    assert actual == text['data']
    return function, dict(full_loaded_text_unchanged=True, full_loaded_text_sha256=base.sha(actual))

def build_reference(output):
    output.mkdir()
    compiler = base.executable('cc')
    cflags = shlex.split(os.environ.get('EXT2FS_CFLAGS', ''))
    link_flags = shlex.split(os.environ.get('EXT2FS_LIBS', '-lext2fs -lcom_err'))
    libraries = {Path(flag).resolve() for flag in link_flags if Path(flag).is_file()}
    source = HERE / 'fixtures/ext2_indirect_reference.c'
    binary = output / 'reference_read'
    command = [compiler, '-O2', '-Wall', '-Wextra', '-Werror',
               *cflags, source, *link_flags, '-o', binary]
    records = []
    base.command(output, 'compile', command, records)
    dynamic = []
    ldd = shutil.which('ldd')
    if ldd:
        raw = base.command(output, 'dynamic-libraries', [ldd, binary], records, accepted=(0, 1))
        for value in re.findall(r'(/[^\s()]+)', raw.decode()):
            path = Path(value).resolve()
            if path.is_file():
                dynamic.append(path)
                libraries.add(path)
    if not any('libext2fs' in path.name for path in libraries):
        raise RuntimeError('Cannot identify the actual reference libext2fs library')
    receipt = dict(compiler=str(compiler), compiler_sha256=base.sha(compiler.read_bytes()),
                   source_sha256=base.sha(source.read_bytes()), binary_sha256=base.sha(binary.read_bytes()),
                   libraries={str(path): base.sha(path.read_bytes()) for path in sorted(libraries)},
                   compiler_include_flags=cflags, linker_arguments=link_flags,
                   dynamic_library_paths=[str(path) for path in sorted(dynamic)],
                   reference_api='ext2fs_namei + ext2fs_file_llseek + ext2fs_file_read',
                   writes_filesystem=False, maximum_requested_bytes=1048576, commands=records)
    (output / 'report.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return binary, receipt

class Harness:
    def __init__(self, function, image, output):
        self.function, self.original, self.output = function, image, output
        self.image = C.create_string_buffer(b'\xa7' * 16 + image + b'\xa7' * 16, len(image) + 32)
        self.calls = []
        output.mkdir()

    def call(self, label, request, expected, capacity):
        inp = C.create_string_buffer(b'\xa7' * 7 + request + b'\xa7' * 11, len(request) + 18)
        out = C.create_string_buffer(b'\xa7' * (capacity + 32), capacity + 32)
        result = self.function(C.addressof(self.image) + 16, len(self.original),
                               C.addressof(inp) + 7, len(request), C.addressof(out) + 13, capacity)
        assert result == len(expected), (label, result, len(expected))
        full = b'\xa7' * 13 + expected + b'\xa7' * (capacity + 19 - len(expected))
        assert out.raw == full, (label, 'full output and suffix')
        assert inp.raw == b'\xa7' * 7 + request + b'\xa7' * 11
        assert self.image.raw == b'\xa7' * 16 + self.original + b'\xa7' * 16
        path = self.output / (str(len(self.calls)).zfill(3) + '-native-buffer.bin')
        path.write_bytes(out.raw)
        self.calls.append(dict(label=label, result=result, request_hex=request.hex(),
                              output_capacity=capacity, output_path=str(path),
                              output_sha256=base.sha(out.raw), exact_data_bytes=len(expected),
                              untouched_suffix_bytes=capacity - len(expected),
                              inputs_unchanged=True, external_canaries_unchanged=True))



def campaign(function, reference, manifest, output):
    output.mkdir()
    image = Path(manifest['image']).read_bytes()
    harness = Harness(function, image, output / 'native-calls')
    for path, words in manifest['metadata'].items():
        harness.call('stat:' + path, native.request(path), struct.pack('<6Q', *words), 64)
    references, spans = [], []
    reference_dir = output / 'reference-calls'
    reference_dir.mkdir()
    for index, (label, path, offset, count) in enumerate(indirect_fixture.windows(manifest['block_size'])):
        expected = indirect_fixture.expected(manifest, path, offset, count)
        raw = base.command(reference_dir, str(index).zfill(3),
                           [reference, manifest['image'], path, offset, count], references)
        assert raw == expected, ('independent library versus authored sparse contents', label)
        harness.call(label, native.request(path, 1, offset, count), expected, count + 37)
        spans.append(dict(label=label, path=path, offset=offset, count=count,
                          actual_bytes=len(raw), reference_sha256=base.sha(raw),
                          reference_output=references[-1]['stdout']))
    assert Path(manifest['image']).read_bytes() == image
    report = dict(schema='heptakernel.ext2-indirect-geometry.v1', status='PASS',
                  block_size=manifest['block_size'], image_sha256=base.sha(image),
                  physical_image_bytes=len(image), mapping_capacity_blocks=manifest['mapping_capacity_blocks'],
                  maximum_mapping_bytes=manifest['maximum_mapping_bytes'],
                  structural_tree_capacity_only=True, linux_max_file_size_equivalence=False,
                  pinned_linux_max_file_bytes=manifest['pinned_linux_max_file_bytes'],
                  pinned_linux_source=manifest['pinned_linux_source'],
                  largest_logical_file_size=max(row[2] for row in manifest['metadata'].values()),
                  native_calls=len(harness.calls), span_reads=len(spans),
                  exact_read_bytes=sum(row['actual_bytes'] for row in spans),
                  stat_bytes_compared=96, native_records=harness.calls,
                  reference_records=spans, reference_commands=references,
                  max_positive_read_end=max(row['offset'] + row['actual_bytes'] for row in spans if row['actual_bytes']),
                  image_unchanged=True, requests_unchanged=True,
                  all_output_suffixes_and_canaries_unchanged=True,
                  independent_library_and_authored_contents_match=True)
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report

def source_inputs():
    paths = {Path(__file__).resolve(), HERE / 'ext2_indirect_fixture_support.py',
             HERE / 'fixtures/ext2_indirect_reference.c'}
    paths |= {ROOT / 'src/ext2_readonly.hepta', ROOT / 'compatibility/ext2-readonly-abi.json',
              ROOT / 'compatibility/hia-link-views-toolchain-lock.json'}
    for module in tuple(sys.modules.values()):
        name = getattr(module, '__file__', None)
        if name:
            path = Path(name).resolve()
            if path.suffix == '.py' and (path.is_relative_to(ROOT) or path.is_relative_to(HERE)):
                paths.add(path)
    return {str(path): path.read_bytes() for path in sorted(paths)}

def main():
    if sys.flags.optimize:
        raise RuntimeError('Qualification requires Python assertions enabled')
    if C.sizeof(C.c_void_p) != 8:
        raise RuntimeError('Qualification requires a 64-bit host')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    frozen = source_inputs()
    snapshots = output / 'source-inputs'
    snapshots.mkdir()
    source_rows = []
    for index, (path, data) in enumerate(frozen.items()):
        saved = snapshots / (str(index).zfill(2) + '-' + Path(path).name)
        saved.write_bytes(data)
        source_rows.append(dict(original=path, saved=str(saved), sha256=base.sha(data)))
    report = dict(schema='heptakernel.ext2-indirect-host.v1', status='FAIL',
                  source_inputs=source_rows, source='src/ext2_readonly.hepta',
                  exact_repository_source_compiled=True,
                  maximum_read_bytes=1048576, host_mounts=0, physical_images_bytes=12582912,
                  structural_tree_capacity_only=True, linux_max_file_size_equivalence=False,
                  full_linux_acceptance='HOLD')
    try:
        assert native.SOURCE.resolve() == ROOT / 'src/ext2_readonly.hepta'
        shared, build = native.native_build(output / 'native', args.compiler_dir.resolve())
        function, loaded = load_checked(shared)
        build.update(loaded)
        report['native_build'] = build
        reference, reference_build = build_reference(output / 'reference')
        report['reference_build'] = reference_build
        frozen_time = time.monotonic_ns()
        report['code_frozen_monotonic_ns'] = frozen_time
        geometries = []
        for bs in (1024, 2048, 4096):
            fixture = indirect_fixture.generate(output / ('fixture-' + str(bs)), bs, frozen_time)
            geometries.append(campaign(function, reference, fixture, output / ('calls-' + str(bs))))
        for path, data in frozen.items():
            assert Path(path).read_bytes() == data, ('source changed', path)
        report.update(status='PASS', geometries=geometries, source_hash_reread_unchanged=True,
                      native_calls=sum(row['native_calls'] for row in geometries),
                      span_reads=sum(row['span_reads'] for row in geometries),
                      exact_read_bytes=sum(row['exact_read_bytes'] for row in geometries),
                      stat_bytes_compared=sum(row['stat_bytes_compared'] for row in geometries),
                      all_fixtures_authored_after_code_freeze=True,
                      ordinary_valid_filesystems_only=True)
    except BaseException as exc:
        report['failure'] = type(exc).__name__ + ': ' + str(exc)
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'native_calls', 'span_reads',
          'exact_read_bytes', 'stat_bytes_compared', 'full_linux_acceptance')}, sort_keys=True))

if __name__ == '__main__':
    main()
