#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute actual ordinary TLS admission and NONBLOCK returns into route V6.

The full bridge, process record and initialized TLS work are explicit fixtures.
No privileged TLS executes. Actual prepare=0 leaves pending work and never
invokes COMPLETE here; it is not the frame adapter's completed TLS status.
"""
from __future__ import annotations
import argparse, ast, ctypes as C, gzip, hashlib, json, secrets, sys
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit('Route boundary checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_default_task_callback_route_tls_v6_host as host
import test_default_task_callback_nonblock_boundary_v5 as old_boundary
import test_disk_init_tls_frame_host as tls_model
native, model, campaign, roots = host.native, host.model, host.cases, host.roots
nb, nbmodel = old_boundary.nb, old_boundary.nbmodel
encode, decode, load_library = old_boundary.encode, old_boundary.decode, old_boundary.load_library
identity, sha = native.identity, native.sha
SCHEMA = 'heptakernel.default-task-callback-route-boundary-v6.v1'
RAW, BINDING, WORK, CONTEXT = 13, 14, 15, 16


def source_paths():
    pending, seen = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop().resolve()
        if path in seen: continue
        assert path.is_relative_to(ROOT); seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = ([entry.name for entry in node.names] if isinstance(node, ast.Import) else
                     [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file(): pending.append(candidate)
    return sorted(set(host.source_paths()) | set(old_boundary.source_paths()) | seen)


def update(values, index, raw):
    result = list(values); result[index] = raw; return tuple(result)


def plans(seed):
    result = []; all_cases = campaign.cases(seed)
    delegated = [row for row in all_cases if row['operation'] == 'complete'
        and row['family'] in ('delegate-history', 'wait-exit-history', 'captured-predicate')
        and model.whole('complete', row['before'])[0] == 0
        and model.word(row['before'][12], 56) == 1]
    assert len(delegated) == 72
    handled = {}
    for row in all_cases:
        if row['operation'] == 'complete' and row['family'] == 'handled-tls-history' and model.whole('complete', row['before'])[0] == 0:
            slot = model.word(row['before'][3], 24)
            option = model.word(row['before'][3], 320 + slot * 160 + 72) & 0xffffffff
            handled.setdefault((slot, option), row)
    assert len(handled) == 4

    def initial(row, label, ready=False):
        before = row['before']; slot = model.word(before[3], 24)
        padding = lambda tag, size: hashlib.shake_256(seed + label.encode() + tag).digest(size)
        raw = before[3][320 + 160 * slot:480 + 160 * slot] + padding(b'raw-padding', 32)
        if ready: _, binding, work = tls_model.ready_roots(seed, label)
        else: binding, work = padding(b'invalid-binding', 96), padding(b'invalid-work', 1312)
        values = (*before, raw, binding, work, bytes(122880) + padding(b'context-padding', 32))
        for offset in (32, 40, 48): values = model.mutate(values, 12, offset, model.UNCALLED)
        return model.mutate(values, 12, 56, 0)

    def step(steps, operation, before, *, lengths=None, code=0, role='normal'):
        values = tuple(before)
        if operation == 'prepare':
            sizes = (160, 64, 1280) if lengths is None else tuple(lengths)
            indices = (RAW, BINDING, WORK)
            status, changed = tls_model.prepare_model(tuple(values[index] for index in indices), sizes)
            for index, raw in zip(indices, changed, strict=True): values = update(values, index, raw)
        elif operation in ('begin', 'end'):
            indices, sizes = (RAW, CONTEXT), (160, 122880)
            if operation == 'begin': status, raw, context = nbmodel.oracle_begin(values[RAW], values[CONTEXT], sizes)
            else: status, raw, context = nbmodel.oracle_end(values[RAW], values[CONTEXT], code, sizes)
            values = update(update(values, RAW, raw), CONTEXT, context)
        else:
            assert operation == 'complete'
            indices, sizes = (12, 3, 4), (256, 1408, 4096)
            status, after = model.whole('complete', values[:13])
            values = (*after, *values[13:])
        assert all(len(before[index]) >= length for index, length in zip(indices, sizes, strict=True))
        steps.append(dict(operation=operation, before=tuple(before), after=values, status=status,
            indices=indices, lengths=sizes, bridge_u32=code, role=role))
        return status, values

    for row in delegated:
        label = 'delegate-' + row['name']; values = initial(row, label); steps = []; first = values
        prepared, values = step(steps, 'prepare', values)
        assert prepared == 1 and values == first
        began, values = step(steps, 'begin', values); assert began == 0
        # This transition explicitly supplies the old full bridge's raw output.
        values = update(values, RAW, row['before'][12][64:224] + values[RAW][160:])
        code = model.word(row['before'][12], 32)
        ended, values = step(steps, 'end', values, code=code); assert ended == code
        receipt = row['before'][12]
        for at, value in ((32, code), (40, prepared), (48, ended), (56, 1)):
            receipt = model.put(receipt, at, value)
        receipt = receipt[:64] + values[RAW][:160] + receipt[224:]
        before_complete = update(values, 12, receipt)
        status, values = step(steps, 'complete', before_complete); assert status == 0
        # Each control resets the full fixture; it is not a live callback retry.
        wrong = model.mutate(before_complete, 12, 40, 0)
        status, unchanged = step(steps, 'complete', wrong, role='fabricated-tls-zero-control')
        assert status == -71 & model.MASK and unchanged == wrong
        if code == 16:
            wrong = model.mutate(before_complete, 12, 48, 0)
            status, unchanged = step(steps, 'complete', wrong, role='false-zero-exit-control')
            assert status == -71 & model.MASK and unchanged == wrong
        result.append(dict(name=label, kind='delegation-boundary', steps=steps))

    for (slot, option), row in sorted(handled.items()):
        for variant in ('pending', 'generation', 'identity', 'busy', 'failed', 'phase'):
            label = f'handled-{slot}-{option}-{variant}'; values = initial(row, label, ready=True)
            if variant == 'generation': values = model.mutate(values, BINDING, 40, model.MASK)
            elif variant == 'identity': values = model.mutate(values, BINDING, 8, model.word(values[BINDING], 8) + 1)
            elif variant in ('busy', 'failed', 'phase'):
                values = model.mutate(values, WORK, 280, dict(busy=1, failed=3, phase=4)[variant])
            steps = []; actual, after = step(steps, 'prepare', values, role=variant)
            expected = dict(pending=0, generation=-75, identity=-116, busy=-16, failed=-5, phase=-22)[variant] & model.MASK
            assert actual == expected, (label, actual, expected)
            if actual == 0:
                assert after[:WORK] == values[:WORK] and after[WORK + 1:] == values[WORK + 1:]
                assert model.word(after[WORK], 1256) == 1
            else:
                assert after == values
                receipt = model.put(row['before'][12], 40, actual)
                before_complete = update(after, 12, receipt)
                returned, unchanged = step(steps, 'complete', before_complete, role='prepare-error-forward')
                assert returned == actual and unchanged == before_complete
            result.append(dict(name=label, kind='pending-or-error-boundary', steps=steps))

    for argument, size in enumerate((160, 64, 1280)):
        for length in (0, size - 1, size + 1):
            label = f'prepare-shape-{argument}-{length}'; values = initial(delegated[0], label)
            lengths = [160, 64, 1280]; lengths[argument] = length; steps = []
            status, after = step(steps, 'prepare', values, lengths=lengths, role='shape-control')
            assert status == -22 & model.MASK and after == values
            result.append(dict(name=label, kind='shape-control', steps=steps))
    assert len(result) == 105 and len({row['name'] for row in result}) == len(result)
    assert sum(len(row['steps']) for row in result) == 421
    return result


def replay(report):
    output = Path(report['output']); seed = (output / 'seed.bin').read_bytes(); assert len(seed) == 32
    counts = {name: 0 for name in ('prepare', 'begin', 'end', 'complete')}
    roles, spans = {}, []
    payload_bytes = guards = accepted = pending = cases = 0
    with gzip.open(output / 'calls.jsonl.gz', 'rt') as stream:
        for expected, line in zip(plans(seed), stream, strict=True):
            row = json.loads(line); cases += 1
            assert row['name'] == expected['name'] and row['kind'] == expected['kind']
            pointers = row['pointers']; assert len(pointers) == len(set(pointers)) == 17
            assert all(type(p) is int and p > roots.GUARD for p in pointers)
            spans.extend((p - roots.GUARD, p + len(raw) + roots.GUARD)
                for p, raw in zip(pointers, expected['steps'][0]['before'], strict=True))
            previous = None; observed = {}
            for actual, step in zip(row['steps'], expected['steps'], strict=True):
                for name in ('operation', 'role', 'bridge_u32'): assert actual[name] == step[name]
                assert actual['lengths'] == list(step['lengths']) and actual['indices'] == list(step['indices'])
                changes = [] if previous is None else model.prior.transfer.changes(previous, step['before'])
                assert actual['fixture_updates'] == changes
                assert decode(actual['before']) == tuple(roots.Root.guarded(raw) for raw in step['before'])
                assert decode(actual['after']) == tuple(roots.Root.guarded(raw) for raw in step['after'])
                assert actual['status'] == step['status']
                if step['operation'] in ('prepare', 'begin', 'end'): observed[step['operation']] = actual['status']
                producer = {}
                if step['operation'] == 'complete' and step['role'] == 'normal':
                    producer = dict(observed)
                    assert producer == dict(prepare=1, begin=0, end=model.word(step['before'][12], 32))
                    assert model.word(step['before'][12], 40) == producer['prepare']
                    assert model.word(step['before'][12], 48) == producer['end']
                    assert step['before'][12][64:224] == step['before'][RAW][:160]
                elif step['role'] == 'prepare-error-forward':
                    producer = dict(prepare=observed['prepare'])
                    assert model.word(step['before'][12], 40) == producer['prepare']
                assert actual['producer_receipt'] == producer
                counts[step['operation']] += 1
                roles[step['role']] = roles.get(step['role'], 0) + 1
                accepted += step['operation'] == 'complete' and step['status'] == 0
                pending += step['operation'] == 'prepare' and step['status'] == 0
                payload_bytes += sum(map(len, step['before'])) + sum(map(len, step['after']))
                guards += 68 * roots.GUARD
                previous = step['after']
    spans.sort(); assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    assert counts == dict(prepare=105, begin=72, end=72, complete=172)
    assert accepted == 72 and pending == 4 and cases == 105
    return dict(actual_native_calls=sum(counts.values()), calls_by_entry=counts, calls_by_role=roles,
        complete_roots_compared=17, complete_pre_post_backing_bytes=payload_bytes,
        complete_pre_post_guard_bytes=guards, cases=cases, unique_disjoint_backings=len(spans),
        accepted_actual_prepare_delegation_receipts=accepted, actual_prepare_pending_without_complete=pending,
        actual_tls_frame_calls=0, actual_handled_tls_completion_receipts=0,
        actual_full_bridge_calls=0, actual_fd_cleanup_calls=0, privileged_provider_calls=0,
        guest_executions=0)


def verify(report):
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    output = Path(report['output']); built = []
    for key, verifier in (('route_native', native.verify), ('nonblock_native', nb.verify)):
        record = report[key]; assert identity(record['path']) == record
        built.append(verifier(json.loads(Path(record['path']).read_bytes())))
    assert report['libraries'] == [built[0]['library'], built[0]['ordinary_tls_prepare']['library'], built[1]['shared_library']]
    assert report['sources'] == {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
    for name in report['sources']: assert (output / 'inputs' / name).read_bytes() == (ROOT / name).read_bytes()
    assert report['observations'] == replay(report)
    assert report['artifacts'] == native.inventory(output)
    assert report['loaded_text_reread'] is True
    assert report['full_bridge_supplied'] is report['process_record_supplied'] is report['initialized_tls_work_supplied'] is True
    assert report['default_runtime_connected'] is False and report['full_linux_acceptance'] == 'HOLD'
    return report


def execute(output, seed, functions):
    live_allocations = []
    with gzip.open(output / 'calls.jsonl.gz', 'wt') as stream:
        for case in plans(seed):
            live = tuple(roots.Root(raw) for raw in case['steps'][0]['before']); live_allocations.append(live)
            row = dict(name=case['name'], kind=case['kind'], pointers=[root.pointer for root in live], steps=[])
            previous = None; observed = {}
            for step in case['steps']:
                changes = [] if previous is None else model.prior.transfer.changes(previous, step['before'])
                actual_receipt = step['operation'] == 'complete' and step['role'] == 'normal'
                error_receipt = step['role'] == 'prepare-error-forward'
                for index, at, value in changes:
                    if index == 12 and (actual_receipt and (at in (40, 48, 56) or 64 <= at < 224)
                                        or error_receipt and at == 40): continue
                    C.memmove(live[index].pointer + at, bytes.fromhex(value), 8)
                producer = {}
                if actual_receipt:
                    assert observed['prepare'] == 1 and observed['begin'] == 0
                    producer = dict(observed)
                    C.memmove(live[12].pointer + 40, model.packed(observed['prepare']), 8)
                    C.memmove(live[12].pointer + 48, model.packed(observed['end']), 8)
                    C.memmove(live[12].pointer + 56, model.packed(observed['prepare']), 8)
                    C.memmove(live[12].pointer + 64, live[RAW].pointer, 160)
                elif error_receipt:
                    producer = dict(prepare=observed['prepare'])
                    C.memmove(live[12].pointer + 40, model.packed(observed['prepare']), 8)
                actual_before = tuple(root.read() for root in live)
                assert actual_before == tuple(roots.Root.guarded(raw) for raw in step['before'])
                if step['operation'] == 'begin': assert observed['prepare'] == 1
                if step['operation'] == 'end': assert observed['begin'] == 0
                arguments = [value for index, length in zip(step['indices'], step['lengths'], strict=True)
                    for value in (live[index].pointer, length)]
                if step['operation'] == 'end': arguments.append(step['bridge_u32'])
                returned = functions[step['operation']](*arguments)
                actual_after = tuple(root.read() for root in live)
                row['steps'].append(dict(operation=step['operation'], role=step['role'],
                    indices=list(step['indices']), lengths=list(step['lengths']), bridge_u32=step['bridge_u32'],
                    fixture_updates=changes, before=encode(actual_before), after=encode(actual_after),
                    status=returned, producer_receipt=producer))
                assert returned == step['status'], (case['name'], step['operation'], returned, step['status'])
                assert actual_after == tuple(roots.Root.guarded(raw) for raw in step['after']), case['name']
                if step['operation'] in ('prepare', 'begin', 'end'): observed[step['operation']] = returned
                previous = step['after']
            stream.write(json.dumps(row, sort_keys=True) + '\n')


def run(route_report, nonblock_report, output):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), route_native=identity(route_report),
        nonblock_native=identity(nonblock_report), full_bridge_supplied=True, process_record_supplied=True,
        initialized_tls_work_supplied=True, default_runtime_connected=False, full_linux_acceptance='HOLD')
    try:
        route = native.verify(json.loads(Path(route_report).read_bytes()))
        nonblock = nb.verify(json.loads(Path(nonblock_report).read_bytes()))
        libraries = [route['library'], route['ordinary_tls_prepare']['library'], nonblock['shared_library']]
        sources = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name in sources:
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
        first = load_library(libraries[0]['path'], {native.author.COMPLETE: (3, False)})
        second = load_library(libraries[1]['path'], {native.author.tls_frame.PREPARE: (3, False)})
        third = load_library(libraries[2]['path'], {nb.EXPORTS[0]: (2, False), nb.EXPORTS[1]: (2, True)})
        functions = dict(complete=first[1][native.author.COMPLETE], prepare=second[1][native.author.tls_frame.PREPARE],
            begin=third[1][nb.EXPORTS[0]], end=third[1][nb.EXPORTS[1]])
        seed = secrets.token_bytes(32); (output / 'seed.bin').write_bytes(seed)
        execute(output, seed, functions)
        for _, _, (address, body) in (first, second, third): assert C.string_at(address, len(body)) == body
        report.update(status='PASS', libraries=libraries, sources=sources, loaded_text_reread=True,
            observations=replay(report), artifacts=native.inventory(output))
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('route-native-report', 'nonblock-native-report', 'output', 'verify'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.verify: report = verify(json.loads(args.verify.read_bytes()))
    else:
        assert args.route_native_report and args.nonblock_native_report and args.output
        report = run(args.route_native_report, args.nonblock_native_report, args.output)
    print(json.dumps(dict(status=report['status'], **report['observations']), sort_keys=True))


if __name__ == '__main__': main()
