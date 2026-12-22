#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pass actual original NONBLOCK end returns into the new ordinary COMPLETE.

The full bridge, process cleanup and TLS completion remain supplied fixtures.
This test claims only the executed ordinary begin/end/COMPLETE boundary.
"""
from __future__ import annotations
import argparse, base64, ctypes as C, gzip, json, secrets, sys, zlib
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit('Boundary verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_default_task_callback_complete_tls_v5_host as host
import disk_init_nonblock_build_support as nb
import test_disk_init_nonblock as nbmodel
native, model, cases, roots = host.native, host.model, host.cases, host.roots
identity, sha = native.identity, native.sha
SCHEMA = 'heptakernel.default-task-callback-nonblock-boundary-v5.v1'


def source_paths():
    return sorted(set(host.source_paths()) | set(nb.source_paths()) |
                  {Path(__file__).resolve(), Path(nbmodel.__file__).resolve()})


def encode(values):
    return [base64.b64encode(zlib.compress(value, 9)).decode() for value in values]


def decode(values):
    return tuple(zlib.decompress(base64.b64decode(value, validate=True)) for value in values)


def selected(seed):
    rows = [row for row in cases.cases(seed) if row['operation'] == 'complete'
            and row['family'] in ('delegate-history', 'wait-exit-history')
            and model.whole('complete', row['before'])[0] == 0]
    assert len(rows) == 16
    return rows


def prediction(case):
    before = case['before']; slot = model.word(before[3], 24)
    raw, context = before[3][320 + 160 * slot:480 + 160 * slot], bytes(122880)
    started, br, bc = nbmodel.oracle_begin(raw, context)
    assert started == 0
    supplied = before[12][64:224]
    code = model.word(before[12], 32)
    ended, er, ec = nbmodel.oracle_end(supplied, bc, code)
    assert ended == code and er == supplied and ec == context
    corrected = model.mutate(before, 12, 48, ended)
    status, after = model.whole('complete', corrected)
    assert status == 0
    steps = [(started, (*before, br, bc)), (ended, (*before, er, ec)),
             (status, (*after, er, ec))]
    if code == 16:
        bad = model.mutate(before, 12, 48, 0)
        refused, unchanged = model.whole('complete', bad)
        assert refused == (-71 & model.MASK) and unchanged == bad
        steps.append((refused, (*unchanged, er, ec)))
    return dict(initial=(*before, raw, context), after_supplied_bridge=(*before, supplied, bc),
                before_complete=(*corrected, er, ec), steps=steps, bridge=code)


def replay(report):
    output = Path(report['output']); seed = (output / 'seed.bin').read_bytes()
    assert len(seed) == 32
    counts = dict(begin=0, end=0, complete=0, false_zero_exit_refusals=0, backing_bytes=0, guard_bytes=0)
    with gzip.open(output / 'calls.jsonl.gz', 'rt') as stream:
        for case, line in zip(selected(seed), stream, strict=True):
            row = json.loads(line); expected = prediction(case)
            assert row['name'] == case['name'] and row['supplied_bridge_u32'] == expected['bridge']
            for key in ('initial', 'after_supplied_bridge', 'before_complete'):
                assert decode(row[key]) == expected[key]
            if expected['bridge'] == 16:
                assert decode(row['before_control']) == expected['steps'][3][1]
            else: assert row['before_control'] is None
            pointers = row['pointers']; assert len(pointers) == len(set(pointers)) == 15
            spans = sorted((p - roots.GUARD, p + len(raw) + roots.GUARD)
                           for p, raw in zip(pointers, expected['initial'], strict=True))
            assert all(p > roots.GUARD for p in pointers)
            assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
            for actual, (status, values) in zip(row['steps'], expected['steps'], strict=True):
                assert actual['status'] == status
                assert decode(actual['guarded_roots']) == tuple(roots.Root.guarded(raw) for raw in values)
                counts['backing_bytes'] += sum(map(len, values)); counts['guard_bytes'] += 30 * roots.GUARD
            counts['begin'] += 1; counts['end'] += 1; counts['complete'] += 1
            counts['false_zero_exit_refusals'] += len(expected['steps']) == 4
    assert (counts['begin'], counts['end'], counts['complete'], counts['false_zero_exit_refusals']) == (16, 16, 16, 8)
    return dict(**counts, actual_native_calls=56, complete_roots_compared=15,
                actual_full_bridge_calls=0, actual_fd_cleanup_calls=0, privileged_provider_calls=0,
                actual_tls_completion_calls=0, guest_executions=0)


def verify(report):
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    output = Path(report['output'])
    built = []
    for key, verifier in (('complete_native', native.verify), ('nonblock_native', nb.verify)):
        row = report[key]; assert identity(row['path']) == row
        built.append(verifier(json.loads(Path(row['path']).read_bytes())))
    assert report['libraries'] == [built[0]['library'], built[1]['shared_library']]
    assert report['sources'] == {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
    for name in report['sources']:
        assert (output / 'inputs' / name).read_bytes() == (ROOT / name).read_bytes()
    assert replay(report) == report['observations']
    assert report['artifacts'] == native.inventory(output)
    assert report['loaded_text_reread'] is True
    assert report['full_bridge_supplied'] is report['tls_completion_supplied'] is report['process_record_supplied'] is True
    assert report['default_runtime_connected'] is False and report['full_linux_acceptance'] == 'HOLD'
    return report


def load_library(path, exports):
    library = C.CDLL(str(path)); parsed = native.elf(Path(path).read_bytes())
    text = parsed['sections']['.text']; functions = {}
    for name, widths in exports.items():
        fn = getattr(library, name)
        fn.argtypes = [C.c_void_p, C.c_uint64] * widths[0]
        if widths[1]: fn.argtypes.append(C.c_uint32)
        fn.restype = C.c_uint64; functions[name] = fn
    name = next(iter(functions))
    base = C.cast(functions[name], C.c_void_p).value - parsed['symbols'][name]['value']
    assert C.string_at(base + text['address'], text['size']) == text['data']
    return library, functions, (base + text['address'], text['data'])


def run(complete_report, nonblock_report, output):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        complete_native=identity(complete_report), nonblock_native=identity(nonblock_report),
        full_bridge_supplied=True, tls_completion_supplied=True, process_record_supplied=True,
        default_runtime_connected=False, full_linux_acceptance='HOLD')
    try:
        complete = native.verify(json.loads(Path(complete_report).read_bytes()))
        nonblock = nb.verify(json.loads(Path(nonblock_report).read_bytes()))
        libraries = [complete['library'], nonblock['shared_library']]
        sources = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name in sources:
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
        first = load_library(libraries[0]['path'], {native.author.COMPLETE: (3, False)})
        second = load_library(libraries[1]['path'], {nb.EXPORTS[0]: (2, False), nb.EXPORTS[1]: (2, True)})
        complete_fn, begin_fn, end_fn = first[1][native.author.COMPLETE], second[1][nb.EXPORTS[0]], second[1][nb.EXPORTS[1]]
        seed = secrets.token_bytes(32); (output / 'seed.bin').write_bytes(seed)
        execute(output, seed, complete_fn, begin_fn, end_fn)
        for address, body in (first[2], second[2]): assert C.string_at(address, len(body)) == body
        report.update(status='PASS', libraries=libraries, sources=sources, loaded_text_reread=True,
            observations=replay(report), artifacts=native.inventory(output))
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return verify(json.loads((output / 'report.json').read_bytes()))


def execute(output, seed, complete_fn, begin_fn, end_fn):
    with gzip.open(output / 'calls.jsonl.gz', 'wt') as stream:
        for case in selected(seed):
            expected = prediction(case)
            live = tuple(roots.Root(raw) for raw in expected['initial'])
            def values(): return tuple(root.read()[roots.GUARD:-roots.GUARD] for root in live)
            def check_values(want):
                assert tuple(root.read() for root in live) == tuple(roots.Root.guarded(raw) for raw in want)
            def step(fn, args, index):
                status = fn(*args); want_status, want_values = expected['steps'][index]
                actual = tuple(root.read() for root in live)
                row['steps'].append(dict(status=status, guarded_roots=encode(actual)))
                assert status == want_status, (case['name'], index, status, want_status)
                check_values(want_values)
                return status
            row = dict(name=case['name'], supplied_bridge_u32=expected['bridge'], initial=encode(values()),
                pointers=[root.pointer for root in live], steps=[], before_control=None)
            nb_args = [live[13].pointer, 160, live[14].pointer, 122880]
            step(begin_fn, nb_args, 0)
            # Supplied full-bridge output is an explicit fixture transition.
            C.memmove(live[13].pointer, expected['after_supplied_bridge'][13], 160)
            check_values(expected['after_supplied_bridge'])
            row['after_supplied_bridge'] = encode(values())
            ended = step(end_fn, [*nb_args, expected['bridge']], 1)
            receipt = model.put(case['before'][12], 48, ended)
            receipt = receipt[:64] + values()[13] + receipt[224:]
            C.memmove(live[12].pointer, receipt, len(receipt))
            check_values(expected['before_complete']); row['before_complete'] = encode(values())
            args = [live[12].pointer, 256, live[3].pointer, 1408, live[4].pointer, 4096]
            step(complete_fn, args, 2)
            if expected['bridge'] == 16:
                # Deliberate fresh fixture reset for a false-zero refusal.
                for root, raw in zip(live, expected['steps'][3][1], strict=True):
                    C.memmove(root.pointer, raw, len(raw))
                check_values(expected['steps'][3][1]); row['before_control'] = encode(values())
                step(complete_fn, args, 3)
            stream.write(json.dumps(row, sort_keys=True) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('complete-native-report', 'nonblock-native-report', 'output', 'verify'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.verify: report = verify(json.loads(args.verify.read_bytes()))
    else:
        assert args.complete_native_report and args.nonblock_native_report and args.output
        report = run(args.complete_native_report, args.nonblock_native_report, args.output)
    print(json.dumps(dict(status=report['status'], **report['observations']), sort_keys=True))


if __name__ == '__main__': main()
