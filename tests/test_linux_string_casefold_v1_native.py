#!/usr/bin/env python3
"""Qualify two native HIA casefold exports against exact pinned Linux C."""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes
import gzip
import json
import mmap
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_linux_string_casefold_v1 as author
import hia_link_views_support as views
import hia_primitives_native as native
import linux_string_casefold_v1_cases as catalog

SCHEMA = 'heptakernel.linux-string-casefold-v1-native.v1'
LINUX_COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
REFERENCE = ROOT / 'tests/linux_reference/bitmap_replace_locked/lib/string.c'
REFERENCE_LOCK = ROOT / 'compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json'
CTYPE = ROOT / 'tests/linux_reference/kstrtoull_locked'
CTYPE_LOCK = ROOT / 'compatibility/native-linux-kstrtoull-v1-linux-source-lock.json'
SCOPE = dict(guest_executions=0, default_runtime_integrated=False, full_linux_acceptance='HOLD')
OBSERVED = dict(complete_roots=True, complete_guards=True, loaded_text_unchanged=True,
                individual_loads_traced=False, native_memory_access_order_measured=False)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def same(actual, expected, message):
    native.require(encoded(actual) == encoded(expected), message)


def entry(name):
    return 'native_linux_' + name + '_v1'


def inputs():
    return {str(Path(path).resolve().relative_to(ROOT)): native.identity(path) for path in (
        __file__, catalog.__file__, author.__file__, native.__file__, views.__file__,
        author.SOURCE, author.CONTRACT, REFERENCE, REFERENCE_LOCK, CTYPE_LOCK,
        CTYPE / 'include/linux/ctype.h', CTYPE / 'lib/ctype.c')}


def locked_bytes(path, lock_path, upstream):
    raw = path.read_bytes()
    lock = json.loads(lock_path.read_bytes())
    same(lock['commit'], LINUX_COMMIT, 'Wrong Linux source commit')
    rows = [row for row in lock['files'] if row['upstream_path'] == upstream]
    native.require(len(rows) == 1, 'Missing unique pinned Linux source')
    row = rows[0]
    same(row['local_path'], str(path.relative_to(ROOT)), 'Wrong pinned source path')
    same(len(raw), row['bytes'], 'Changed pinned source length')
    same(native.sha(raw), row['sha256'], 'Changed pinned source bytes')
    return raw


def reference_files():
    raw = locked_bytes(REFERENCE, REFERENCE_LOCK, 'lib/string.c').decode()
    definitions = []
    for name in catalog.NAMES:
        matches = re.findall(r'(?m)^int ' + name + r'\([^\n]*\)\n\{[\s\S]*?^\}\n', raw)
        native.require(len(matches) == 1, 'Missing exact Linux definition ' + name)
        definitions.append(matches[0])
    header = '#include <stddef.h>\n#include <linux/ctype.h>\n'
    header += ''.join('#define ' + name + ' oracle_' + name + '\n' for name in catalog.NAMES)
    return {
        'linux-reference.c': (header + '\n'.join(definitions)).encode(),
        'linux-ctype.c': locked_bytes(CTYPE / 'lib/ctype.c', CTYPE_LOCK, 'lib/ctype.c'),
        'include/linux/ctype.h': locked_bytes(CTYPE / 'include/linux/ctype.h', CTYPE_LOCK, 'include/linux/ctype.h'),
        'include/linux/compiler.h': b'',
        'include/linux/export.h': b'#define EXPORT_SYMBOL(name)\n',
    }


def reference_argv(compiler, output):
    return [compiler, '-std=gnu11', '-O2', '-fno-builtin', '-fno-stack-protector',
        '-nostdlib', '-shared', '-fPIC', '-Wl,--no-undefined', '-Wl,-Bsymbolic',
        '-Wl,-z,noexecstack', '-I' + str(output / 'include'), '-o',
        str(output / 'linux-reference.so'), str(output / 'linux-reference.c'),
        str(output / 'linux-ctype.c')]


def linux_reference(output):
    files = reference_files()
    for name, raw in files.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    compiler = shutil.which('cc')
    native.require(compiler is not None, 'C compiler is required')
    compiler = str(Path(compiler).resolve())
    argv = reference_argv(compiler, output)
    process = subprocess.run(argv, capture_output=True, timeout=60)
    (output / 'linux-reference.stdout').write_bytes(process.stdout)
    (output / 'linux-reference.stderr').write_bytes(process.stderr)
    native.require(process.returncode == 0 and not process.stderr, 'Pinned Linux oracle compile failed')
    library = output / 'linux-reference.so'
    native.inspect_oracle_library(library, ['oracle_' + name for name in catalog.NAMES])
    loaded = ctypes.CDLL(str(library))
    for name in catalog.NAMES:
        fn = getattr(loaded, 'oracle_' + name)
        fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p] + ([ctypes.c_size_t] if name == 'strncasecmp' else [])
        fn.restype = ctypes.c_int
    return loaded, dict(upstream_commit=LINUX_COMMIT, output=str(output), argv=argv,
        exit_code=process.returncode, compiler=native.identity(compiler), library=native.identity(library),
        files={name: native.identity(output / name) for name in files},
        stdout=native.identity(output / 'linux-reference.stdout'),
        stderr=native.identity(output / 'linux-reference.stderr'))


def verify_reference(receipt):
    output = Path(receipt['output'])
    for key in ('compiler', 'library', 'stdout', 'stderr'):
        same(native.identity(receipt[key]['path']), receipt[key], 'Changed Linux oracle ' + key)
    native.inspect_oracle_library(receipt['library']['path'], ['oracle_' + name for name in catalog.NAMES])
    files = reference_files()
    same(receipt['files'], {name: native.identity(output / name) for name in files}, 'Changed Linux oracle inputs')
    for name, raw in files.items():
        native.require((output / name).read_bytes() == raw, 'Changed exact Linux input ' + name)
    same(receipt['upstream_commit'], LINUX_COMMIT, 'Changed Linux commit')
    same(receipt['exit_code'], 0, 'Failed Linux compilation')
    same(receipt['library'], native.identity(output / 'linux-reference.so'), 'Wrong Linux library')
    same(receipt['argv'], reference_argv(receipt['compiler']['path'], output), 'Changed Linux compile command')
    native.require(not Path(receipt['stdout']['path']).read_bytes() and
                   not Path(receipt['stderr']['path']).read_bytes(), 'Linux compile diagnostics')


def root_bytes(payload, alignment):
    return b'\xa5' * (32 + alignment) + payload + b'\x5a' * 32


class Buffer:
    def __init__(self, payload, alignment):
        self.length = len(payload)
        self.initial = root_bytes(payload, alignment)
        self.owner = (ctypes.c_ubyte * len(self.initial)).from_buffer_copy(self.initial)
        self.address = ctypes.addressof(self.owner) + 32 + alignment

    def complete(self):
        return bytes(self.owner)


def call(loaded, name, roots, args):
    return loaded[entry(name)](*[word for root in roots for word in (root.address, root.length)], *args)


def ordinary_row(index, case, result, after, oracle):
    name, payloads, args, label = case
    return dict(index=index, name=name, args=args, label=label, payloads_hex=[payload.hex() for payload in payloads],
        result=result, before_hex=[root_bytes(payload, (index + root_index) % 8).hex() for root_index, payload in enumerate(payloads)],
        after_hex=after, oracle=oracle)


def ordinary_expected(index, case):
    name, payloads, args, label = case
    result = catalog.expected(name, payloads, args)
    roots = [root_bytes(payload, (index + root_index) % 8).hex() for root_index, payload in enumerate(payloads)]
    oracle = None if result == catalog.INVALID else dict(result=result, before_hex=roots, after_hex=roots)
    return ordinary_row(index, case, result, roots, oracle)


def mapping_hex(payload):
    size = ((len(payload) + 64 + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE
    return (b'\xa5' * (size - len(payload)) + payload).hex()


def mapping_record(view, payload):
    view.check(payload)
    return dict(before_hex=view.initial.hex(), after_hex=view.mapping[view.prefix:view.prefix + view.accessible_size].hex(),
        readonly=True, logical_end_prot_none=True)


def mapping_expected(payload):
    return dict(before_hex=mapping_hex(payload), after_hex=mapping_hex(payload),
                readonly=True, logical_end_prot_none=True)


def protected_worker(build_path, trace_path):
    loaded = native.Loaded(json.loads(build_path.read_bytes()))
    counts = Counter()
    with gzip.open(trace_path, 'xt', encoding='utf-8') as stream:
        def retain(row):
            stream.write(encoded(row) + '\n')
            counts[row['kind']] += 1
        for index, (name, payloads, args, label) in enumerate(catalog.protected_cases()):
            roots = [views.GuardedView(payload, readonly=True, guard_end=True) for payload in payloads]
            try:
                result = call(loaded, name, roots, args)
                same(result, catalog.expected(name, payloads, args), 'Protected result differs')
                retain(dict(kind='guarded', index=index, name=name, args=args, result=result,
                    roots=[mapping_record(view, payload) for view, payload in zip(roots, payloads, strict=True)]))
            finally:
                for root in roots:
                    root.close()
        for index, (name, payload, left, right, args) in enumerate(catalog.alias_cases()):
            root = views.GuardedView(payload, readonly=True, guard_end=True)
            try:
                result = loaded[entry(name)](root.address + left, len(payload) - left,
                    root.address + right, len(payload) - right, *args)
                same(result, catalog.expected(name, [payload[left:], payload[right:]], args), 'Alias result differs')
                retain(dict(kind='alias', index=index, name=name, left=left, right=right, args=args,
                    result=result, root=mapping_record(root, payload)))
            finally:
                root.close()
        root = views.GuardedView(b'', readonly=True, guard_end=True)
        try:
            for pointer_kind, address in (('null', 0), ('prot_none', root.address)):
                for index, (name, lengths, args, expected) in enumerate(catalog.inaccessible_cases()):
                    result = loaded[entry(name)](address, lengths[0], address, lengths[1], *args)
                    same(result, expected, 'Inaccessible input result differs')
                    retain(dict(kind=pointer_kind, index=index, name=name, lengths=lengths, args=args, result=result,
                        backing=None if pointer_kind == 'null' else mapping_record(root, b'')))
        finally:
            root.close()
    loaded.check()
    print(encoded(dict(status='PASS', categories=dict(counts), native_calls=sum(counts.values()),
        page_bytes=mmap.PAGESIZE, loaded_text_unchanged=True, trace=native.identity(trace_path))))


def protected_expected():
    for index, (name, payloads, args, label) in enumerate(catalog.protected_cases()):
        yield dict(kind='guarded', index=index, name=name, args=args,
            result=catalog.expected(name, payloads, args), roots=[mapping_expected(payload) for payload in payloads])
    for index, (name, payload, left, right, args) in enumerate(catalog.alias_cases()):
        yield dict(kind='alias', index=index, name=name, left=left, right=right, args=args,
            result=catalog.expected(name, [payload[left:], payload[right:]], args), root=mapping_expected(payload))
    for pointer_kind in ('null', 'prot_none'):
        for index, (name, lengths, args, result) in enumerate(catalog.inaccessible_cases()):
            yield dict(kind=pointer_kind, index=index, name=name, lengths=lengths, args=args, result=result,
                backing=None if pointer_kind == 'null' else mapping_expected(b''))


def verify_protected(receipt, build_path, python):
    same(receipt['exit_code'], 0, 'Protected subprocess failed')
    for key in ('stdout', 'stderr'):
        same(native.identity(receipt[key]['path']), receipt[key], 'Changed protected ' + key)
    native.require(not Path(receipt['stderr']['path']).read_bytes(), 'Protected diagnostics')
    observed = json.loads(Path(receipt['stdout']['path']).read_bytes())
    same(native.identity(observed['trace']['path']), observed['trace'], 'Changed protected trace')
    counts = Counter()
    with gzip.open(observed['trace']['path'], 'rt', encoding='utf-8') as stream:
        for expected in protected_expected():
            line = stream.readline()
            native.require(bool(line), 'Missing protected observation')
            same(json.loads(line), expected, 'Changed protected observation')
            counts[expected['kind']] += 1
        native.require(stream.read() == '', 'Trailing protected observations')
    same(observed, dict(status='PASS', categories=dict(counts), native_calls=sum(counts.values()),
        page_bytes=mmap.PAGESIZE, loaded_text_unchanged=True, trace=observed['trace']), 'Changed protected summary')
    same(receipt['argv'], [python, '-I', '-S', '-B', str(Path(__file__).resolve()),
        '--protected-worker', str(build_path), '--protected-trace', observed['trace']['path']], 'Changed protected command')
    return dict(counts)


def controls(output, args):
    rows = []
    for plan in catalog.CONTROLS:
        directory = output / plan['name']
        directory.mkdir()
        source = directory / 'subject.hepta'
        source.write_text(catalog.control_source(author.source(), plan))
        built = native.build(directory / 'build', source, author.EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
        loaded = native.Loaded(built)
        name, payloads, arguments = plan['case']
        roots = [Buffer(payload, root_index) for root_index, payload in enumerate(payloads)]
        result = call(loaded, name, roots, arguments)
        same(result, plan['result'], 'Incorrect control result differs')
        native.require(all(root.complete() == root.initial for root in roots), 'Incorrect control changed roots')
        loaded.check()
        rows.append(dict(name=plan['name'], entry=name, args=arguments, result=result,
            before_hex=[root.initial.hex() for root in roots], after_hex=[root.complete().hex() for root in roots],
            build_report=native.identity(directory / 'build/report.json'), native_calls=1,
            detected=True, loaded_text_unchanged=True))
    return rows


def verify_controls(rows):
    same(len(rows), len(catalog.CONTROLS), 'Missing compiled controls')
    for row, plan in zip(rows, catalog.CONTROLS, strict=True):
        same(native.identity(row['build_report']['path']), row['build_report'], 'Changed control build report')
        built = json.loads(Path(row['build_report']['path']).read_bytes())
        same(built['exports'], author.EXPORTS, 'Wrong control exports')
        native.verify_build(built)
        native.require(Path(built['source']['path']).read_text() == catalog.control_source(author.source(), plan),
                       'Wrong independently compiled control')
        name, payloads, args = plan['case']
        roots = [root_bytes(payload, root_index).hex() for root_index, payload in enumerate(payloads)]
        same(row, dict(name=plan['name'], entry=name, args=args, result=plan['result'],
            before_hex=roots, after_hex=roots, build_report=row['build_report'], native_calls=1,
            detected=True, loaded_text_unchanged=True), 'Changed compiled control observation')


def verify_report(report):
    same(report['schema'], SCHEMA, 'Wrong schema')
    same(report['status'], 'PASS', 'Incomplete campaign')
    same(report['scope'], SCOPE, 'Changed component scope')
    same(report['observed'], OBSERVED, 'Changed observation claims')
    same(report['inputs'], inputs(), 'Changed campaign inputs')
    same(report['literal_checks'], catalog.literal_checks(), 'Changed independent literal count')
    author.check()
    for key in ('build_report', 'journal', 'protected_process', 'python'):
        same(native.identity(report[key]['path']), report[key], 'Changed artifact ' + key)
    built = json.loads(Path(report['build_report']['path']).read_bytes())
    same(built['source'], native.identity(author.SOURCE), 'Wrong native source')
    same(built['exports'], author.EXPORTS, 'Wrong exports')
    native.verify_build(built)
    verify_reference(report['linux_reference'])
    counts, families = Counter(), Counter()
    oracle_count = refused = 0
    with gzip.open(report['journal']['path'], 'rt', encoding='utf-8') as stream:
        for index, case in enumerate(catalog.cases()):
            line = stream.readline()
            native.require(bool(line), 'Missing ordinary observation')
            expected = ordinary_expected(index, case)
            same(json.loads(line), expected, 'Changed complete roots or result at ' + str(index))
            counts[case[0]] += 1
            families[case[3]] += 1
            oracle_count += expected['oracle'] is not None
            refused += expected['result'] == catalog.INVALID
        native.require(stream.read() == '', 'Trailing ordinary observations')
    same(report['native_calls'], sum(counts.values()), 'Changed native call count')
    same(report['by_export'], dict(counts), 'Changed export coverage')
    same(report['by_family'], dict(families), 'Changed case coverage')
    same(report['linux_oracle_calls'], oracle_count, 'Changed Linux oracle count')
    same(report['refused_calls'], refused, 'Changed refusal count')
    protected = verify_protected(json.loads(Path(report['protected_process']['path']).read_bytes()),
        Path(report['build_report']['path']), report['python']['path'])
    same(report['protected_categories'], protected, 'Changed protected coverage')
    same(report['protected_calls'], sum(protected.values()), 'Changed protected call count')
    verify_controls(report['controls'])
    return dict(status='PASS', saved_observations=sum(counts.values()), linux_oracle_observations=oracle_count,
        refused_observations=refused, protected_observations=sum(protected.values()),
        compiled_incorrect_observations=len(catalog.CONTROLS), new_subject_calls=0,
        new_subject_compiles=0, new_library_loads=0)


def campaign(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    author.check()
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), inputs=inputs(), scope=SCOPE,
        observed=OBSERVED, python=native.identity(sys.executable), literal_checks=catalog.literal_checks())
    try:
        built = native.build(output / 'build', author.SOURCE, author.EXPORTS,
            args.core_compiler, args.disjoint_compiler_dir)
        report['build_report'] = native.identity(output / 'build/report.json')
        loaded = native.Loaded(built)
        oracle, report['linux_reference'] = linux_reference(output)
        counts, families = Counter(), Counter()
        oracle_count = refused = 0
        journal = output / 'observations.jsonl.gz'
        with gzip.open(journal, 'xt', encoding='utf-8') as stream:
            for index, case in enumerate(catalog.cases()):
                name, payloads, arguments, label = case
                roots = [Buffer(payload, (index + root_index) % 8) for root_index, payload in enumerate(payloads)]
                result = call(loaded, name, roots, arguments)
                expected = catalog.expected(name, payloads, arguments)
                same(result, expected, 'Native result differs at ' + str(index))
                native.require(all(root.complete() == root.initial for root in roots), 'Native changed complete roots')
                reference = None
                if expected != catalog.INVALID:
                    copies = [Buffer(payload, (index + root_index) % 8) for root_index, payload in enumerate(payloads)]
                    value = getattr(oracle, 'oracle_' + name)(copies[0].address, copies[1].address, *arguments) & catalog.MASK
                    same(value, expected, 'Pinned Linux return differs at ' + str(index))
                    native.require(all(root.complete() == root.initial for root in copies), 'Linux changed complete roots')
                    reference = dict(result=value, before_hex=[root.initial.hex() for root in copies],
                        after_hex=[root.complete().hex() for root in copies])
                    oracle_count += 1
                row = ordinary_row(index, case, result, [root.complete().hex() for root in roots], reference)
                stream.write(encoded(row) + '\n')
                counts[name] += 1
                families[label] += 1
                refused += expected == catalog.INVALID
        loaded.check()
        argv = [report['python']['path'], '-I', '-S', '-B', str(Path(__file__).resolve()),
            '--protected-worker', str(output / 'build/report.json'),
            '--protected-trace', str(output / 'protected.jsonl.gz')]
        process = subprocess.run(argv, capture_output=True, timeout=180)
        (output / 'protected.stdout').write_bytes(process.stdout)
        (output / 'protected.stderr').write_bytes(process.stderr)
        receipt = dict(argv=argv, exit_code=process.returncode, stdout=native.identity(output / 'protected.stdout'),
            stderr=native.identity(output / 'protected.stderr'))
        native.save(output / 'protected-process.json', receipt)
        protected = verify_protected(receipt, output / 'build/report.json', report['python']['path'])
        report.update(native_calls=sum(counts.values()), by_export=dict(counts), by_family=dict(families),
            linux_oracle_calls=oracle_count, refused_calls=refused, protected_categories=protected,
            protected_calls=sum(protected.values()), journal=native.identity(journal),
            protected_process=native.identity(output / 'protected-process.json'), controls=controls(output, args),
            status='PASS')
        result = verify_report(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        native.save(output / 'report.json', report)
    print(encoded(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler', 'disjoint-compiler-dir', 'output', 'verify-only', 'protected-worker', 'protected-trace'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    native.require(not sys.flags.optimize, 'Assertions must be enabled')
    if args.protected_worker:
        if args.protected_trace is None:
            parser.error('Protected worker requires a trace path')
        return protected_worker(args.protected_worker, args.protected_trace)
    if args.verify_only:
        print(encoded(verify_report(json.loads(args.verify_only.read_bytes()))))
        return
    if not all((args.core_compiler, args.disjoint_compiler_dir, args.output)):
        parser.error('Run requires both pinned compilers and a fresh output path')
    campaign(args)


if __name__ == '__main__':
    main()
