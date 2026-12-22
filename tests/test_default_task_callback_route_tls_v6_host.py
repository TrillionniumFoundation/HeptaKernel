#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the ordinary five-object route-aware COMPLETE graph with complete root histories."""
from __future__ import annotations
import argparse, ast, ctypes as C, gzip, json, secrets, sys, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback TLS host checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools'), str(ROOT / 'tests')]
import default_task_callback_route_tls_v6_build_support as native
import default_task_callback_route_tls_v6_oracle as model
import default_task_callback_route_tls_v6_cases as cases
import test_disk_init_tls_owner as roots
SCHEMA = 'heptakernel.default-task-callback-route-tls-v6-host.v1'
sha, identity = native.sha, native.identity


def source_paths():
    pending, seen = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop().resolve()
        if path in seen: continue
        assert path.is_relative_to(ROOT); seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = ([n.name for n in node.names] if isinstance(node, ast.Import) else
                     [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file(): pending.append(candidate)
    return sorted(set(native.source_paths()) | seen)


def accepted(operation, status):
    return (status == 0 or operation == 'pit_schedule' and status == 1
            or operation == 'selected_frame' and 4096 <= status < 67108864)


def replay(report):
    output = Path(report['output']); seed = (output / 'seed.bin').read_bytes(); assert len(seed) == 32
    campaign = cases.cases(seed); saved, allocations = {}, {}
    referenced = {row['previous'] for row in campaign if row['previous']}
    counts = {name: 0 for name in model.OPERATIONS}
    families = {}; admitted = refused = reused = completed = payload_bytes = guards = 0
    accepted_bridge = accepted_handled = 0
    for row in campaign: families[row['family']] = families.get(row['family'], 0) + 1
    with gzip.open(output / 'calls.jsonl.gz', 'rt') as stream:
        for case, line in zip(campaign, stream, strict=True):
            row = json.loads(line)
            status, after = model.whole(case['operation'], case['before'], case['lengths'], case['bridge'], case['slot'])
            for key in ('name', 'operation', 'bridge', 'slot', 'previous', 'fixture_updates', 'family'):
                assert row[key] == case[key]
            assert row['lengths'] == list(case['lengths'])
            assert row['before'] == [raw.hex() for raw in case['before']]
            assert row['result'] == status and row['after'] == [roots.Root.guarded(raw).hex() for raw in after]
            pointers = row['pointers']
            assert len(pointers) == 13 and len(set(pointers)) == 13 and all(type(p) is int and p > roots.GUARD for p in pointers)
            spans = sorted((p - roots.GUARD, p + len(raw) + roots.GUARD) for p, raw in zip(pointers, case['before'], strict=True))
            assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
            if case['previous']:
                prior = saved[case['previous']]
                assert pointers == prior['pointers']
                before = tuple(bytes.fromhex(raw)[roots.GUARD:-roots.GUARD] for raw in prior['after'])
                assert model.prior.transfer.apply_changes(before, case['fixture_updates']) == case['before']
                reused += 1
            else:
                assert not case['fixture_updates'] and not set(pointers).intersection(allocations)
                allocations.update({p: (p - roots.GUARD, p + len(raw) + roots.GUARD)
                                    for p, raw in zip(pointers, case['before'], strict=True)})
            good = accepted(case['operation'], status)
            admitted += good; refused += not good; counts[case['operation']] += 1
            completed += case['operation'] == 'complete' and good
            if case['operation'] == 'complete' and good:
                accepted_bridge += model.word(case['before'][12], 56) == 1
                accepted_handled += model.word(case['before'][12], 56) == 2
            payload_bytes += sum(map(len, after)); guards += 26 * roots.GUARD
            if case['name'] in referenced:
                saved[case['name']] = row
    spans = sorted(allocations.values())
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    return dict(calls=len(campaign), calls_by_entry=counts, cases_by_family=families,
        accepted_data_controls=admitted, refused_data_controls=refused, same_allocation_calls=reused,
        unique_backing_allocations=len(allocations), all_backings_disjoint=True,
        accepted_completion_receipts=completed, accepted_bridge_route_receipts=accepted_bridge,
        accepted_handled_tls_route_receipts=accepted_handled, complete_backing_bytes=payload_bytes,
        complete_guard_bytes=guards, compared_roots_per_call=13,
        complete_saved_records=len(campaign), genuine_callback_observe_calls=0,
        full_bridge_executions=0, actual_fd_cleanup_executions=0, actual_tls_frame_calls=0,
        actual_tls_prepare_calls=0,
        authenticated_receipts=0, privileged_provider_calls=0,
        actual_interrupts=0, actual_task_transfers=0)


def verify(report):
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    output = Path(report['output']); native_id = report['native_report']
    assert identity(native_id['path']) == native_id
    built = native.verify(json.loads(Path(native_id['path']).read_bytes()))
    assert report['library'] == built['library'] == identity(report['library']['path'])
    assert set(report['sources']) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in report['sources'].items():
        assert identity(ROOT / name) == row and (output / 'inputs' / name).read_bytes() == (ROOT / name).read_bytes()
    assert replay(report) == report['observations']
    assert native.inventory(output) == report['artifacts']
    assert report['loaded_text_reread'] is True
    assert report['host_privileged_calls'] == report['guest_executions'] == report['full_bridge_executions'] == 0
    assert report['default_runtime_connected'] is report['host_success_authenticates_receipts'] is False
    assert report['full_linux_acceptance'] == 'HOLD'
    return report


def run(native_report, output):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
                  host_privileged_calls=0, guest_executions=0, full_bridge_executions=0,
                  default_runtime_connected=False, host_success_authenticates_receipts=False,
                  full_linux_acceptance='HOLD')
    try:
        native_id = identity(native_report); built = native.verify(json.loads(Path(native_report).read_bytes()))
        sources = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name in sources:
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
        library = built['library']; parsed = native.elf(Path(library['path']).read_bytes())
        text = parsed['sections']['.text']; loaded = C.CDLL(library['path'])
        names = dict(zip(model.prior.SIZES, native.pit.author.EXPORTS, strict=True))
        for operation in model.prior.TRANSFER_OPERATIONS:
            names['transfer_' + operation] = 'native_tls_taskpair_' + operation + ('_v3' if operation.endswith('_irq') else '_v2')
        names['complete'] = native.author.COMPLETE
        assert set(names) == set(model.OPERATIONS)
        functions = {}
        for operation, name in names.items():
            fn = getattr(loaded, name); fn.argtypes = [C.c_void_p, C.c_uint64] * len(model.sizes(operation))
            if operation in ('cleanup_finish', 'legacy_finish'): fn.argtypes.append(C.c_uint32)
            fn.restype = C.c_uint64; functions[operation] = fn
        base = C.cast(functions['init'], C.c_void_p).value - parsed['symbols'][names['init']]['value']
        assert C.string_at(base + text['address'], text['size']) == text['data']
        seed = secrets.token_bytes(32); (output / 'seed.bin').write_bytes(seed)
        campaign = cases.cases(seed); live = {}; started = time.monotonic()
        with gzip.open(output / 'calls.jsonl.gz', 'wt') as stream:
            for count, case in enumerate(campaign, 1):
                current = live[case['previous']] if case['previous'] else tuple(roots.Root(raw) for raw in case['before'])
                for index, at, data in case['fixture_updates']:
                    C.memmove(current[index].pointer + at, bytes.fromhex(data), 8)
                assert all(root.owner.raw == roots.Root.guarded(raw) for root, raw in zip(current, case['before'], strict=True))
                args = [value for index, length in zip(model.argument_indices(case['operation'], case['slot']), case['lengths'], strict=True)
                        for value in (current[index].pointer, length)]
                if case['operation'] in ('cleanup_finish', 'legacy_finish'): args.append(case['bridge'])
                returned = functions[case['operation']](*args)
                status, after = model.whole(case['operation'], case['before'], case['lengths'], case['bridge'], case['slot'])
                row = {key: case[key] for key in ('name', 'operation', 'bridge', 'slot', 'previous', 'fixture_updates', 'family')}
                row.update(lengths=list(case['lengths']), result=returned, pointers=[root.pointer for root in current],
                           before=[raw.hex() for raw in case['before']], after=[root.owner.raw.hex() for root in current])
                stream.write(json.dumps(row, sort_keys=True) + '\n')
                assert returned == status, (case['name'], returned, status)
                assert row['after'] == [roots.Root.guarded(raw).hex() for raw in after], case['name']
                live[case['name']] = current
                if count % 100 == 0 or count == len(campaign):
                    (output / 'progress.json').write_text(json.dumps(dict(completed_calls=count, total_calls=len(campaign),
                        elapsed_seconds=time.monotonic() - started, last_case=case['name']), sort_keys=True) + '\n')
        elapsed = time.monotonic() - started
        assert C.string_at(base + text['address'], text['size']) == text['data']
        report.update(status='PASS', native_report=native_id, library=library, sources=sources,
                      loaded_text_reread=True, native_execution_elapsed_seconds=elapsed,
                      observations=replay(report), artifacts=native.inventory(output))
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('native-report', 'output', 'verify'): parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.verify: report = verify(json.loads(args.verify.read_bytes()))
    else:
        assert args.native_report and args.output
        report = run(args.native_report, args.output)
    print(json.dumps(dict(status=report['status'], **report['observations']), sort_keys=True))


if __name__ == '__main__': main()
