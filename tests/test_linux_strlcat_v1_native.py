#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify native HIA strlcat and retain complete independently replayable roots."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
import mmap
from pathlib import Path
import re
import shutil
import subprocess
import sys
sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1] / 'tools')]
import hia_primitives_native as native
import linux_strlcat_v1_cases as catalog
import author_linux_strlcat_v1 as author
from hia_link_views_support import GuardedView

ROOT = native.ROOT
REFERENCE = ROOT / 'tests/linux_reference/bitmap_replace_locked/lib/string.c'
LOCK = ROOT / 'compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json'
SCHEMA = 'heptakernel.linux-strlcat-v1-native.v1'


def same(actual, expected, message):
    native.require(json.dumps(actual, sort_keys=True, allow_nan=False) ==
                   json.dumps(expected, sort_keys=True, allow_nan=False), message)


class Buffer:
    def __init__(self, payload, alignment=0):
        self.prefix = b'\xa5' * (32 + alignment)
        self.payload = payload
        self.initial = self.prefix + payload + b'\x5a' * 32
        self.owner = (C.c_ubyte * len(self.initial)).from_buffer_copy(self.initial)
        self.address = C.addressof(self.owner) + len(self.prefix)
        self.length = len(payload)
    def complete(self): return bytes(self.owner)
    def expected(self, payload): return self.prefix + payload + b'\x5a' * 32


def expected_row(index, case):
    source, destination, count = case
    result, post = catalog.model(*case)
    roots = [(b'\xa5' * (32 + index % 8) + value + b'\x5a' * 32).hex() for value in (source, post)]
    oracle = None if result == catalog.INVALID else dict(result=result, complete_roots_hex=roots)
    return dict(index=index, count=count, source_hex=source.hex(), destination_hex=destination.hex(),
                result=result, complete_roots_hex=roots, oracle=oracle)


def oracle_source():
    raw = REFERENCE.read_bytes(); lock = json.loads(LOCK.read_bytes())
    row, = [r for r in lock['files'] if r['upstream_path'] == 'lib/string.c']
    native.require(len(raw) == row['bytes'] and native.sha(raw) == row['sha256'], 'Pinned Linux source differs')
    bodies = []
    for name in ('strlen', 'strlcat'):
        matches = re.findall(r'(?m)^size_t ' + name + r'\([^\n]*\)\n\{[\s\S]*?^\}\n', raw.decode())
        native.require(len(matches) == 1, 'Exact Linux definition missing')
        bodies.append(matches[0])
    header = '#include <stddef.h>\n#define strlen oracle_strlen\n#define strlcat oracle_strlcat\n#define BUG_ON(x) do { if (x) __builtin_trap(); } while (0)\n'
    return header + '\n'.join(bodies), lock['commit']


def linux_reference(output):
    text, commit = oracle_source(); source = output / 'linux-reference.c'; library = output / 'linux-reference.so'
    source.write_text(text); cc = shutil.which('cc'); native.require(cc is not None, 'C compiler missing')
    argv = [cc, '-std=gnu11', '-O2', '-fno-builtin', '-shared', '-fPIC', '-Wl,-Bsymbolic', '-Wl,-z,noexecstack', '-o', str(library), str(source)]
    process = subprocess.run(argv, capture_output=True, timeout=60)
    (output / 'linux-reference.stdout').write_bytes(process.stdout); (output / 'linux-reference.stderr').write_bytes(process.stderr)
    native.require(process.returncode == 0 and not process.stderr, 'Linux oracle compile failed')
    loaded = C.CDLL(str(library)); fn = loaded.oracle_strlcat
    fn.argtypes, fn.restype = [C.c_void_p, C.c_void_p, C.c_size_t], C.c_size_t
    return loaded, dict(source=native.identity(REFERENCE), lock=native.identity(LOCK), extracted=native.identity(source),
        library=native.identity(library), compiler=native.identity(cc), upstream_commit=commit, argv=argv, exit_code=0)


def mapping(payload, post, readonly):
    size = ((len(payload) + 64 + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE
    before = b'\xa5' * (size - len(payload)) + payload; after = b'\xa5' * (size - len(post)) + post
    return dict(logical_bytes=len(payload), mapped_bytes=size, readonly_mapping=readonly,
        initial_complete_mapping_sha256=native.sha(before), observed_complete_mapping_sha256=native.sha(after),
        expected_complete_mapping_sha256=native.sha(after), complete_mapping_matches=True, payload_hex=post.hex(),
        canaries_unchanged=True, exact_logical_end_has_prot_none_page=True)


def protected_worker(path):
    loaded = native.Loaded(json.loads(path.read_bytes())); rows = []
    for index, (source, destination, count) in enumerate(catalog.protected_cases()):
        expected, post = catalog.model(source, destination, count)
        roots = [GuardedView(source, readonly=True, guard_end=True), GuardedView(destination, guard_end=True)]
        try:
            value = loaded['native_linux_strlcat_v1'](roots[0].address, roots[0].length, roots[1].address, roots[1].length, count)
            same(value, expected, 'Protected return differs')
            rows.append(dict(index=index, result=value, roots=[roots[0].check(source), roots[1].check(post)]))
        finally:
            for root in roots: root.close()
    pointers = []
    for source_extent, destination_extent, count, expected in catalog.pointer_cases():
        value = loaded['native_linux_strlcat_v1'](0, source_extent, 0, destination_extent, count)
        same(value, expected, 'NULL shape refusal differs')
        pointers.append(dict(source_extent=source_extent, destination_extent=destination_extent, count=count, result=value))
    loaded.check(); print(json.dumps(dict(status='PASS', rows=rows, pointers=pointers, loaded_text_unchanged=True)))


def verify_protected(receipt):
    same(receipt['exit_code'], 0, 'Protected process failed')
    for key in ('stdout', 'stderr'): same(native.identity(receipt[key]['path']), receipt[key], 'Changed protected bytes')
    native.require(Path(receipt['stderr']['path']).read_bytes() == b'', 'Protected diagnostics')
    expected = []
    for index, (source, destination, count) in enumerate(catalog.protected_cases()):
        value, post = catalog.model(source, destination, count)
        expected.append(dict(index=index, result=value, roots=[mapping(source, source, True), mapping(destination, post, False)]))
    pointers = [dict(source_extent=s, destination_extent=d, count=c, result=r) for s, d, c, r in catalog.pointer_cases()]
    same(json.loads(Path(receipt['stdout']['path']).read_bytes()),
         dict(status='PASS', rows=expected, pointers=pointers, loaded_text_unchanged=True), 'Protected complete observations differ')
    return len(expected) + len(pointers)


def controls(output, args):
    rows = []; original = author.SOURCE.read_text()
    for name, before, after in catalog.CONTROLS:
        native.require(original.count(before) == 1, 'Control edit must match once')
        directory = output / name; directory.mkdir(); source = directory / 'subject.hepta'
        source.write_text(original.replace(before, after, 1))
        built = native.build(directory / 'build', source, author.EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
        loaded = native.Loaded(built); source_bytes, destination, count = catalog.CONTROL_CASE
        src, dst = Buffer(source_bytes), Buffer(destination)
        value = loaded['native_linux_strlcat_v1'](src.address, src.length, dst.address, dst.length, count)
        expected, post = catalog.control_model(name)
        same(value, expected, 'Compiled incorrect return differs')
        native.require(src.complete() == src.expected(source_bytes) and dst.complete() == dst.expected(post), 'Compiled incorrect roots differ')
        native.require((expected, post) != catalog.model(*catalog.CONTROL_CASE), 'Control did not expose a defect')
        loaded.check()
        rows.append(dict(name=name, result=value, source_root_hex=src.complete().hex(), destination_root_hex=dst.complete().hex(),
                         build_report=native.identity(directory / 'build/report.json'), native_calls=1, detected=True))
    return rows


def verify_report(report):
    same(report['schema'], SCHEMA, 'Wrong schema'); same(report['status'], 'PASS', 'Incomplete campaign')
    same(report['scope'], dict(guest_executions=0, default_runtime_integrated=False, full_linux_acceptance='HOLD'), 'Changed scope')
    expected_inputs = {key: native.identity(path) for key, path in (
        ('runner', __file__), ('catalog', catalog.__file__), ('author', author.__file__), ('contract', author.CONTRACT))}
    same(report['inputs'], expected_inputs, 'Changed campaign inputs'); author.check()
    for key in ('build_report', 'journal', 'protected_process'):
        same(native.identity(report[key]['path']), report[key], 'Changed artifact ' + key)
    built = json.loads(Path(report['build_report']['path']).read_bytes())
    same(built['source'], native.identity(author.SOURCE), 'Wrong HIA source'); same(built['exports'], author.EXPORTS, 'Wrong HIA exports')
    native.verify_build(built)
    count = oracle_count = 0
    with gzip.open(report['journal']['path'], 'rt') as stream:
        for index, case in enumerate(catalog.cases()):
            wanted = expected_row(index, case)
            same(json.loads(next(stream)), wanted, 'Complete saved root/result differs')
            count += 1; oracle_count += wanted['oracle'] is not None
        native.require(stream.read() == '', 'Trailing ordinary observations')
    oracle = report['linux_reference']; text, commit = oracle_source()
    for key in ('source', 'lock', 'extracted', 'library', 'compiler'):
        same(native.identity(oracle[key]['path']), oracle[key], 'Changed Linux oracle ' + key)
    same(oracle['source'], native.identity(REFERENCE), 'Wrong Linux source'); same(oracle['lock'], native.identity(LOCK), 'Wrong source lock')
    same(oracle['upstream_commit'], commit, 'Wrong upstream commit'); same(oracle['exit_code'], 0, 'Oracle failed')
    native.require(Path(oracle['extracted']['path']).read_text() == text, 'Wrong exact C definitions')
    protected = verify_protected(json.loads(Path(report['protected_process']['path']).read_bytes()))
    same(report['native_calls'], count, 'Changed native count'); same(report['linux_oracle_calls'], oracle_count, 'Changed oracle count')
    same(report['protected_calls'], protected, 'Changed protected count'); same(report['loaded_text_unchanged'], True, 'Changed text claim')
    same(len(report['controls']), len(catalog.CONTROLS), 'Missing compiled controls')
    source_bytes, destination, capacity = catalog.CONTROL_CASE
    for plan, row in zip(catalog.CONTROLS, report['controls'], strict=True):
        name, before, after = plan
        same(native.identity(row['build_report']['path']), row['build_report'], 'Changed control report')
        controlled = json.loads(Path(row['build_report']['path']).read_bytes()); native.verify_build(controlled)
        native.require(Path(controlled['source']['path']).read_text() == author.source().replace(before, after, 1), 'Wrong compiled control source')
        result, post = catalog.control_model(name)
        same(row, dict(name=name, result=result,
            source_root_hex=(b'\xa5' * 32 + source_bytes + b'\x5a' * 32).hex(),
            destination_root_hex=(b'\xa5' * 32 + post + b'\x5a' * 32).hex(),
            build_report=row['build_report'], native_calls=1, detected=True), 'Changed compiled control observations')
    return dict(status='PASS', saved_observations=count, linux_oracle_observations=oracle_count,
        protected_observations=protected, compiled_incorrect_observations=len(catalog.CONTROLS),
        new_subject_calls=0, new_subject_compiles=0, new_library_loads=0)


def campaign(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False); author.check()
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        scope=dict(guest_executions=0, default_runtime_integrated=False, full_linux_acceptance='HOLD'),
        inputs={key: native.identity(path) for key, path in (
            ('runner', __file__), ('catalog', catalog.__file__), ('author', author.__file__), ('contract', author.CONTRACT))})
    try:
        built = native.build(output / 'build', author.SOURCE, author.EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
        report['build_report'] = native.identity(output / 'build/report.json'); loaded = native.Loaded(built)
        oracle, report['linux_reference'] = linux_reference(output); count = oracle_count = 0
        journal = output / 'observations.jsonl.gz'
        with gzip.open(journal, 'xt') as stream:
            for index, case in enumerate(catalog.cases()):
                source, destination, capacity = case; wanted, post = catalog.model(*case)
                src, dst = Buffer(source, index % 8), Buffer(destination, index % 8)
                value = loaded['native_linux_strlcat_v1'](src.address, src.length, dst.address, dst.length, capacity)
                same(value, wanted, 'Native result differs at ' + str(index))
                native.require(src.complete() == src.expected(source) and dst.complete() == dst.expected(post), 'Native complete roots differ')
                oracle_row = None
                if wanted != catalog.INVALID:
                    cs, cd = Buffer(source, index % 8), Buffer(destination, index % 8)
                    cvalue = oracle.oracle_strlcat(cd.address, cs.address, capacity)
                    same(cvalue, wanted, 'Linux return differs')
                    native.require(cs.complete() == cs.expected(source) and cd.complete() == cd.expected(post), 'Linux full roots differ')
                    oracle_row = dict(result=cvalue, complete_roots_hex=[cs.complete().hex(), cd.complete().hex()]); oracle_count += 1
                row = dict(index=index, count=capacity, source_hex=source.hex(), destination_hex=destination.hex(),
                    result=value, complete_roots_hex=[src.complete().hex(), dst.complete().hex()], oracle=oracle_row)
                same(row, expected_row(index, case), 'Complete execution observation differs')
                stream.write(json.dumps(row, separators=(',', ':')) + '\n'); count += 1
        loaded.check()
        argv = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()), '--protected-worker', str(output / 'build/report.json')]
        process = subprocess.run(argv, capture_output=True, timeout=180)
        (output / 'protected.stdout').write_bytes(process.stdout); (output / 'protected.stderr').write_bytes(process.stderr)
        receipt = dict(argv=argv, exit_code=process.returncode, stdout=native.identity(output / 'protected.stdout'), stderr=native.identity(output / 'protected.stderr'))
        native.save(output / 'protected-process.json', receipt); protected = verify_protected(receipt)
        report.update(native_calls=count, linux_oracle_calls=oracle_count, protected_calls=protected,
            journal=native.identity(journal), protected_process=native.identity(output / 'protected-process.json'),
            loaded_text_unchanged=True, controls=controls(output, args), status='PASS')
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        native.save(output / 'report.json', report)
    print(json.dumps(verify_report(report)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler', 'disjoint-compiler-dir', 'output', 'verify-only', 'protected-worker'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.protected_worker: return protected_worker(args.protected_worker)
    if args.verify_only: print(json.dumps(verify_report(json.loads(args.verify_only.read_bytes())))); return
    if not all((args.core_compiler, args.disjoint_compiler_dir, args.output)):
        parser.error('Run requires compilers and a fresh output path')
    campaign(args)


if __name__ == '__main__': main()
