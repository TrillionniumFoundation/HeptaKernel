#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute and replay complete allocated-buffer default-frame PIT histories.

The subject is the three-object admitted HIA library. No host model or mock is
called in place of a subject export. Hardware records are ordinary host data;
this campaign contributes no guest interrupt, CR3-switch or Linux syscall count.
"""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import gzip
import json
from pathlib import Path
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions are required')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import default_task_authority_pit_v2_build_support as native
import default_task_authority_pit_v2_cases as cases
import default_task_authority_pit_v2_oracle as oracle
import test_default_task_authority as original_host

SCHEMA = 'heptakernel.default-task-authority-pit-v2-host.v1'
GUARD = original_host.GUARD
Root = original_host.Root
sha, identity = native.sha, native.identity
encoded, decoded = original_host.encoded, original_host.decoded
SYMBOLS = dict(zip(oracle.prior.SIZES, native.original.CALLER_EXPORTS, strict=True))
SYMBOLS['pit_capture'] = 'native_default_task_pit_capture_v2'
READONLY = dict(original_host.READONLY, pit_capture=(0, 1))


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n', encoding='utf-8')


def source_paths():
    return sorted(set(native.source_paths()) | {Path(__file__).resolve(), Path(cases.__file__).resolve(),
        Path(oracle.__file__).resolve(), Path(oracle.prior.__file__).resolve(),
        Path(cases.prior.__file__).resolve(), Path(original_host.__file__).resolve(),
        ROOT / 'tests/test_default_task_authority_pit_v2.py'})


def save_sources(output):
    result = {}
    for path in source_paths():
        relative = str(path.relative_to(ROOT))
        data = path.read_bytes()
        result[relative] = identity(path)
        saved = output / 'inputs' / relative
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(data)
        assert saved.read_bytes() == data
    return result


def check_sources(output, rows):
    assert set(rows) == {str(p.relative_to(ROOT)) for p in source_paths()}
    for name, item in rows.items():
        assert identity(ROOT / name) == item, name
        data = (output / 'inputs' / name).read_bytes()
        assert (len(data), sha(data)) == (item['bytes'], item['sha256']), name


def inventory(rows):
    result = []
    for i, row in enumerate(rows):
        wanted, after, info = oracle.predict(row['entry'], row['before'], row['lengths'], bridge=row['bridge'])
        result.append(dict(index=i, name=row['name'], entry=row['entry'], category=row['category'],
            lengths=list(row['lengths']), bridge=row['bridge'], root_ids=list(row['root_ids']),
            reused=list(row['reused']), result=encoded(wanted), model_effects=info,
            roots=[dict(bytes=len(before), before_sha256=sha(before), after_sha256=sha(complete))
                   for before, complete in zip(row['before'], after, strict=True)]))
    return result


class Loaded:
    def __init__(self, built, snapshot):
        self.built, self.snapshot = built, snapshot
        self.path = Path(built['shared_library']['path'])
        self.original = self.path.read_bytes()
        assert snapshot['payloads'] == [self.original] and snapshot['seals'] == 15
        assert identity(self.path) == built['shared_library']
        self.parsed = native.elf(self.original)
        self.library = C.CDLL(str(snapshot['paths'][0]))
        self.functions = {}
        for entry, symbol in SYMBOLS.items():
            function = getattr(self.library, symbol)
            function.argtypes = [C.c_void_p, C.c_uint64] * len(oracle.SIZES[entry])
            if entry in ('cleanup_finish', 'legacy_finish'):
                function.argtypes.append(C.c_uint32)
            function.restype = C.c_uint64
            self.functions[entry] = function
        bases = {C.cast(getattr(self.library, name), C.c_void_p).value
                 - self.parsed['symbols'][name]['value'] for name in native.EXPORTS}
        assert len(bases) == 1
        self.base = bases.pop()
        self.text = self.parsed['sections']['.text']
        self.binding = native.text_bindings(built['caller'], built['raw_wait'], built['terminal'], self.path)
        assert self.binding == built['native_text_binding']
        self.reread()

    def reread(self):
        assert self.path.read_bytes() == self.original == self.snapshot['paths'][0].read_bytes()
        assert C.string_at(self.base + self.text['address'], self.text['size']) == self.text['data']
        for name in native.EXPORTS:
            assert C.cast(getattr(self.library, name), C.c_void_p).value == self.base + self.parsed['symbols'][name]['value']

    def receipt(self):
        return dict(subject_library=identity(self.path), linux_memfd_seals=15,
            loaded_complete_text_bytes=self.text['size'], loaded_complete_text_sha256=sha(self.text['data']),
            bound_exports=list(native.EXPORTS), whole_objects=3, original_provider_exports=5,
            prelink_capacity=24, text_modified=False)


def validate(row, actual, after, before):
    wanted, expected, info = oracle.predict(row['entry'], before, row['lengths'], bridge=row['bridge'])
    assert actual == wanted, (row['name'], encoded(actual), encoded(wanted))
    assert after == expected, (row['name'], [sha(p) for p in after], [sha(p) for p in expected])
    for index in READONLY[row['entry']]:
        assert after[index] == before[index], (row['name'], 'readonly', index)
    for size, old, new in zip(oracle.SIZES[row['entry']], before, after, strict=True):
        assert old[size:] == new[size:], (row['name'], 'allocation tail')
    if row['entry'] == 'pit_capture' and actual not in (0, 1):
        assert after == before, (row['name'], 'PIT refusal changed a root')
    if row['entry'] == 'selected_frame':
        assert after == before
    return info


def line(stream, value):
    stream.write((json.dumps(value, sort_keys=True) + '\n').encode())
    stream.flush()


def execute(rows, output, loaded, report):
    owners, counts, returns, effects = {}, Counter(), Counter(), Counter()
    payload_bytes = guard_bytes = reuses = 0
    journal_path = output / 'roots.jsonl.gz'
    with gzip.GzipFile(filename=str(journal_path), mode='wb', compresslevel=6, mtime=0) as journal:
        for index, row in enumerate(rows):
            roots, reused = [], []
            for root_id, before in zip(row['root_ids'], row['before'], strict=True):
                if root_id in owners:
                    root = owners[root_id]
                    assert root.payload() == before, (row['name'], root_id, 'continuous allocation')
                    reuses += 1
                    reused.append(root_id)
                else:
                    root = Root(before)
                    owners[root_id] = root
                roots.append(root)
            assert tuple(reused) == row['reused']
            assert all(0 <= n <= root.length for n, root in zip(row['lengths'], roots, strict=True))
            ranges = sorted((r.address, r.address + len(r.owner)) for r in roots)
            assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
            original = tuple(root.complete() for root in roots)
            line(journal, dict(stage='before', index=index, name=row['name'], entry=row['entry'],
                lengths=list(row['lengths']), bridge=row['bridge'], root_ids=list(row['root_ids']),
                reused=reused, payload_addresses=[r.pointer for r in roots],
                guarded_hex=[p.hex() for p in original]))
            if index % 128 == 0:
                loaded.reread()
            report['attempted_subject_calls'] += 1
            args = [value for root, length in zip(roots, row['lengths'], strict=True)
                    for value in (root.pointer, length)]
            if row['entry'] in ('cleanup_finish', 'legacy_finish'):
                args.append(row['bridge'])
            result = int(loaded.functions[row['entry']](*args))
            report['actual_subject_calls'] += 1
            complete = tuple(root.complete() for root in roots)
            # Persist every observed byte before checking expected behavior.
            line(journal, dict(stage='after', index=index, name=row['name'],
                               result=encoded(result), guarded_hex=[p.hex() for p in complete]))
            after = tuple(root.payload() for root in roots)
            info = validate(row, result, after, row['before'])
            counts[row['entry']] += 1
            returns[str(result)] += 1
            for name in ('pit_capture', 'pit_switch', 'logical_publication', 'logical_consumption',
                         'logical_wake', 'parent_continuation_armed'):
                effects[name] += bool(info.get(name, False))
            payload_bytes += sum(map(len, row['before'])) + sum(map(len, after))
            guard_bytes += 2 * len(roots) * 2 * GUARD
            if index % 128 == 0:
                write_json(output / 'progress.json', dict(phase='completed', index=index,
                    name=row['name'], attempted_subject_calls=report['attempted_subject_calls'],
                    actual_subject_calls=report['actual_subject_calls']))
    loaded.reread()
    ranges = sorted((r.address, r.address + len(r.owner)) for r in owners.values())
    assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
    assert report['actual_subject_calls'] == report['attempted_subject_calls'] == len(rows)
    return dict(journal=identity(journal_path), actual_calls=len(rows), allocated_roots=len(owners),
        root_reuses=reuses, by_entry=dict(sorted(counts.items())), returns=dict(sorted(returns.items())),
        model_effects_checked=dict(sorted(effects.items())), complete_payload_bytes=payload_bytes,
        complete_guard_bytes=guard_bytes, provider_calls_independently_instrumented=False)


def replay(rows, output, execution):
    assert identity(output / 'roots.jsonl.gz') == execution['journal']
    previous, pointers, intervals = {}, {}, {}
    counts, returns, effects = Counter(), Counter(), Counter()
    reuses = payload_bytes = guard_bytes = 0
    with gzip.open(output / 'roots.jsonl.gz', 'rb') as stream:
        events = (json.loads(raw) for raw in stream)
        for index, row in enumerate(rows):
            before, observed = next(events), next(events)
            assert before['stage'] == 'before' and observed['stage'] == 'after'
            assert before['index'] == observed['index'] == index
            assert before['name'] == observed['name'] == row['name']
            assert before['entry'] == row['entry'] and before['lengths'] == list(row['lengths'])
            assert before['bridge'] == row['bridge'] and before['root_ids'] == list(row['root_ids'])
            guarded_before = tuple(bytes.fromhex(raw) for raw in before['guarded_hex'])
            guarded_after = tuple(bytes.fromhex(raw) for raw in observed['guarded_hex'])
            assert guarded_before == tuple(Root.guarded(raw) for raw in row['before'])
            after = tuple(raw[GUARD:-GUARD] for raw in guarded_after)
            assert guarded_after == tuple(Root.guarded(raw) for raw in after)
            assert list(map(len, after)) == list(map(len, row['before']))
            result = decoded(observed['result'])
            info = validate(row, result, after, row['before'])
            reused = []
            for rid, old, new, address in zip(row['root_ids'], row['before'], after,
                                             before['payload_addresses'], strict=True):
                assert isinstance(address, int) and address >= GUARD
                interval = (address - GUARD, address + len(old) + GUARD)
                if rid in previous:
                    assert previous[rid] == old and pointers[rid] == address and intervals[rid] == interval
                    reused.append(rid)
                    reuses += 1
                previous[rid], pointers[rid], intervals[rid] = new, address, interval
            assert reused == list(row['reused']) == before['reused']
            counts[row['entry']] += 1
            returns[str(result)] += 1
            for name in ('pit_capture', 'pit_switch', 'logical_publication', 'logical_consumption',
                         'logical_wake', 'parent_continuation_armed'):
                effects[name] += bool(info.get(name, False))
            payload_bytes += sum(map(len, row['before'])) + sum(map(len, after))
            guard_bytes += 2 * len(after) * 2 * GUARD
        assert next(events, None) is None
    ranges = sorted(intervals.values())
    assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
    assert execution['actual_calls'] == len(rows)
    assert execution['allocated_roots'] == len(previous) and execution['root_reuses'] == reuses
    assert execution['by_entry'] == dict(sorted(counts.items()))
    assert execution['returns'] == dict(sorted(returns.items()))
    assert execution['model_effects_checked'] == dict(sorted(effects.items()))
    assert execution['complete_payload_bytes'] == payload_bytes
    assert execution['complete_guard_bytes'] == guard_bytes
    return dict(status='PASS', calls_replayed=len(rows), root_reuses=reuses,
        complete_payload_bytes=payload_bytes, complete_guard_bytes=guard_bytes,
        actual_subject_calls=0, guest_executions=0)


def verify_saved(output):
    output = Path(output).resolve()
    report = json.loads((output / 'report.json').read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    assert report['output'] == str(output)
    check_sources(output, report['source_inputs'])
    assert identity(report['native_report']['path']) == report['native_report']
    built = native.verify(json.loads(Path(report['native_report']['path']).read_bytes()))
    assert built['native_text_binding'] == report['native_text_binding']
    assert built['stack'] == report['standalone_stack']
    assert identity(output / 'seed.bin') == report['seed']
    rows, design = cases.campaign((output / 'seed.bin').read_bytes())
    assert design == report['design']
    assert identity(output / 'case-inventory.json') == report['case_inventory']
    assert json.loads((output / 'case-inventory.json').read_bytes()) == inventory(rows)
    assert report['actual_subject_calls'] == report['attempted_subject_calls'] == design['planned_calls']
    assert report['execution']['by_entry'] == design['by_entry']
    assert report['execution']['root_reuses'] == design['planned_root_reuses']
    assert report['complete_readback'] == replay(rows, output, report['execution'])
    assert report['hardware_observations_are_fixture_data'] is True
    assert report['guest_executions'] == report['hardware_interrupts'] == 0
    assert report['runtime_qualified'] is report['default_scheduler_integrated'] is False
    assert report['library']['subject_library'] == built['shared_library']
    assert report['library']['bound_exports'] == list(native.EXPORTS)
    assert report['library']['whole_objects'] == 3 and report['library']['original_provider_exports'] == 5
    return report


def run(output, native_report):
    output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), actual_subject_calls=0,
        attempted_subject_calls=0, guest_executions=0, hardware_interrupts=0,
        hardware_observations_are_fixture_data=True, runtime_qualified=False,
        default_scheduler_integrated=False, full_linux_acceptance='HOLD')
    write_json(output / 'report.json', report)
    try:
        built = native.verify(json.loads(native_report.read_bytes()))
        assert C.sizeof(C.c_void_p) == C.sizeof(C.c_uint64) == 8
        assert built['stack']['required_stack_bytes'] <= 65536
        seed = bytes(range(32))
        (output / 'seed.bin').write_bytes(seed)
        rows, design = cases.campaign(seed)
        write_json(output / 'case-inventory.json', inventory(rows))
        report.update(source_inputs=save_sources(output), native_report=identity(native_report),
            native_text_binding=built['native_text_binding'], standalone_stack=built['stack'],
            seed=identity(output / 'seed.bin'), case_inventory=identity(output / 'case-inventory.json'),
            python=identity(Path(sys.executable).resolve()), design=design)
        write_json(output / 'report.json', report)
        library = built['shared_library']
        with native.unified.sealed_objects([Path(library['path'])], [library['sha256']]) as snapshot:
            loaded = Loaded(built, snapshot)
            report['library'] = loaded.receipt()
            report['execution'] = execute(rows, output, loaded, report)
            report['complete_readback'] = replay(rows, output, report['execution'])
            loaded.reread()
        check_sources(output, report['source_inputs'])
        assert native.verify(built) == built
        report.update(status='PASS', elapsed_seconds=time.monotonic() - started)
        write_json(output / 'report.json', report)
        assert verify_saved(output) == report
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), elapsed_seconds=time.monotonic() - started)
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--native-report', type=Path)
    parser.add_argument('--replay-only', action='store_true')
    args = parser.parse_args()
    if args.replay_only:
        assert args.native_report is None
        result = verify_saved(args.output)
    else:
        assert args.native_report is not None
        result = run(args.output.resolve(), args.native_report.resolve())
    print(json.dumps(dict(status=result['status'], output=result['output'],
        actual_subject_calls=0 if args.replay_only else result['actual_subject_calls'],
        historical_subject_calls=result['actual_subject_calls'], by_entry=result['execution']['by_entry'],
        replay_only=args.replay_only, guest_executions=0), sort_keys=True))


if __name__ == '__main__':
    main()
