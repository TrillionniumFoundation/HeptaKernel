#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare both complete native bootstraps on identical actual guarded buffers.

Every retained v1 case is executed against both real ordinary graphs.  After
checking v1's full output, restore the observed pre-call bytes at the same
addresses, run v2, and retain v2's output for the next call in that lifetime.
No provider is replaced, stubbed, or executed with privilege on the host.
"""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import json
import platform
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions are required')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import default_task_domain_bootstrap_v2_build_support as native
import test_default_task_domain_bootstrap_v1_host as reference
import default_task_domain_bootstrap_v1_cases as cases
import default_task_domain_bootstrap_v1_oracle as model

SCHEMA = 'heptakernel.default-task-domain-bootstrap-equivalence-host.v2'
identity, sha = native.identity, native.sha
GUARD, guarded = reference.GUARD, reference.guarded


def source_paths():
    return sorted(set(native.source_paths()) | set(reference.source_paths()) | {Path(__file__).resolve()})


def saved_stream(path, name):
    return gzip.open(Path(path) / name, 'rt')


def replay(report, old):
    output = Path(report['output'])
    seed = (output / 'seed.bin').read_bytes()
    assert len(seed) == 32 and seed == (Path(old['output']) / 'seed.bin').read_bytes()
    totals = reference.stats()
    current = previous = addresses = last_after = None
    retired = set()
    with saved_stream(output, 'attempts.jsonl.gz') as attempts, \
            saved_stream(output, 'returns.jsonl.gz') as returns, \
            saved_stream(output, 'restores.jsonl.gz') as restores, \
            saved_stream(output, 'retirements.jsonl.gz') as retirements, \
            saved_stream(old['output'], 'returns.jsonl.gz') as predecessor:
        def retire():
            assert current is not None and current not in retired
            row = json.loads(next(retirements))
            assert row == dict(lifetime=current, pointers=addresses,
                full_guarded_sha256=[sha(b) for b in last_after],
                full_guarded_bytes=[len(b) for b in last_after])
            retired.add(current); totals['lifetimes'] += 1

        for serial, case in enumerate(cases.cases(seed)):
            attempt = json.loads(next(attempts))
            returned = json.loads(next(returns))
            restored = json.loads(next(restores))
            original = json.loads(next(predecessor))
            if case['lifetime'] != current:
                if current is not None:
                    retire()
                assert case['previous'] is None and case['lifetime'] not in retired
                current, addresses = case['lifetime'], attempt['pointers']
                assert len(addresses) == 3 and all(type(p) is int and p > GUARD for p in addresses)
                spans = sorted((p-GUARD, p+len(b)+GUARD) for p,b in zip(addresses, case['before'], strict=True))
                assert all(a[1] <= b[0] for a,b in zip(spans, spans[1:]))
            else:
                assert case['previous'] == previous and attempt['pointers'] == addresses
                before = [bytearray(b[GUARD:-GUARD]) for b in last_after]
                for update in case['fixture_updates']:
                    index, at = update['root'], update['offset']
                    was, now = bytes.fromhex(update['before_hex']), bytes.fromhex(update['after_hex'])
                    assert len(was) == len(now) and bytes(before[index][at:at+len(was)]) == was
                    before[index][at:at+len(now)] = now
                assert tuple(map(bytes, before)) == case['before']
            initial = [guarded(b).hex() for b in case['before']]
            assert attempt == dict(reference.header(case, serial, addresses), before=initial)
            status, after, detail = model.predict(case['before'], case['lengths'])
            last_after = [guarded(b) for b in after]
            expected_after = [b.hex() for b in last_after]
            assert original['serial'] == serial and original['name'] == case['name']
            assert (original['result'], original['after']) == (status, expected_after)
            assert restored == dict(serial=serial, name=case['name'], pointers=addresses,
                source='actual pre-v1 guarded snapshot', before_v2=initial)
            assert returned == dict(serial=serial, name=case['name'], pointers=addresses,
                v1_result=status, v2_result=status, v1_after=expected_after, v2_after=expected_after)
            reference.count(totals, case, status, detail)
            previous = case['name']
        if current is not None:
            retire()
        assert not any(s.read() for s in (attempts, returns, restores, retirements, predecessor))
    assert totals['calls'] == 446 and totals['lifetimes'] == 410 and totals['reused_calls'] == 36
    assert totals['accepted'] == 31 and totals['refused'] == 415
    totals.update(saved_only=True, new_subject_calls=0, physical_page_accesses=0,
        provider_counts_are_model_attribution=True, observed_internal_call_trace=False)
    case_summary = json.loads(json.dumps(totals))
    assert case_summary == old['replay']
    return dict(status='PASS', cases=446, v1_calls=446, v2_calls=446,
        same_actual_addresses=True, all_full_guarded_roots_equal=True,
        all_predecessor_saved_outputs_equal=True, full_before_restored_between_entries=True,
        v2_after_retained_for_continuous_histories=True, case_summary=case_summary,
        new_subject_calls=0, new_guest_executions=0, new_compiler_executions=0)


def load_graph(built, export, output, label):
    library = C.CDLL(built['library']['path'])
    entry = getattr(library, export)
    entry.argtypes = [C.c_void_p, C.c_uint64] * 3
    entry.restype = C.c_uint64
    parsed = native.elf(Path(built['library']['path']).read_bytes())
    section = parsed['sections']['.text']
    base = C.cast(entry, C.c_void_p).value - parsed['symbols'][export]['value']
    address = base + section['address']
    body = C.string_at(address, section['size'])
    assert body == section['data']
    (output / (label + '-loaded-text-before.bin')).write_bytes(body)
    return library, entry, address, body


def run(output, native_report, v1_host_report):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
        native_report=identity(native_report), v1_host_reference=identity(v1_host_report),
        guest_executions=0, privileged_operations=0, physical_page_accesses=0,
        physical_ownership_grants=0, actual_cr3_changes=0,
        default_runtime_connected=False, full_linux_acceptance='HOLD')
    try:
        old = reference.verify(json.loads(Path(v1_host_report).read_bytes()))
        old_native = reference.native.verify(json.loads(Path(old['native_report']['path']).read_bytes()))
        built = native.verify(json.loads(Path(native_report).read_bytes()))
        assert old_native['compilers'] == built['compilers']
        assert all(old_native['objects'][role]['object_sha256'] == built['objects'][role]['object_sha256']
                   for role in ('vm_state', 'paging', 'owner_v2'))
        assert platform.machine() == 'x86_64' and sys.byteorder == 'little' and C.sizeof(C.c_void_p) == 8
        sources = {str(p.relative_to(ROOT)): identity(p) for p in source_paths()}
        for name, row in sources.items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes(); assert sha(raw) == row['sha256']; target.write_bytes(raw)
        seed = (Path(old['output']) / 'seed.bin').read_bytes(); (output / 'seed.bin').write_bytes(seed)
        graphs = [load_graph(old_native, reference.native.author.EXPORT, output, 'v1'),
                  load_graph(built, native.author.EXPORT, output, 'v2')]
        counts = dict(v1=0, v2=0)
        roots = current = previous = None
        with gzip.open(output/'attempts.jsonl.gz', 'wt') as attempts, \
                gzip.open(output/'returns.jsonl.gz', 'wt') as returns, \
                gzip.open(output/'restores.jsonl.gz', 'wt') as restores, \
                gzip.open(output/'retirements.jsonl.gz', 'wt') as retirements:
            def retire():
                snapshots = [r.snapshot() for r in roots]
                assert all(b == guarded(r.body()) for r,b in zip(roots,snapshots,strict=True))
                reference.emit(retirements, dict(lifetime=current, pointers=[r.address for r in roots],
                    full_guarded_sha256=[sha(b) for b in snapshots],
                    full_guarded_bytes=[len(b) for b in snapshots]))

            for serial, case in enumerate(cases.cases(seed)):
                if case['lifetime'] != current:
                    if current is not None:
                        retire()
                    assert case['previous'] is None
                    roots, current = [reference.Root(b) for b in case['before']], case['lifetime']
                else:
                    assert case['previous'] == previous
                    for update in case['fixture_updates']:
                        roots[update['root']].update(update['offset'],
                            bytes.fromhex(update['before_hex']), bytes.fromhex(update['after_hex']))
                addresses = [r.address for r in roots]
                assert tuple(r.body() for r in roots) == case['before']
                initial = [r.snapshot() for r in roots]
                assert initial == [guarded(b) for b in case['before']]
                reference.emit(attempts, dict(reference.header(case,serial,addresses),
                    before=[b.hex() for b in initial]))
                expected, after, detail = model.predict(case['before'],case['lengths'])
                expected_after = [guarded(b) for b in after]
                args = [v for r,n in zip(roots,case['lengths'],strict=True) for v in (r.address,n)]
                first = graphs[0][1](*args); counts['v1'] += 1
                first_after = [r.snapshot() for r in roots]
                assert first == expected and first_after == expected_after, (case['name'],'v1',detail)
                for r, before in zip(roots,initial,strict=True):
                    C.memmove(r.address-GUARD, before, len(before))
                restored = [r.snapshot() for r in roots]
                reference.emit(restores,dict(serial=serial,name=case['name'],pointers=addresses,
                    source='actual pre-v1 guarded snapshot',before_v2=[b.hex() for b in restored]))
                assert restored == initial and [r.address for r in roots] == addresses
                second = graphs[1][1](*args); counts['v2'] += 1
                second_after = [r.snapshot() for r in roots]
                reference.emit(returns,dict(serial=serial,name=case['name'],pointers=addresses,
                    v1_result=first,v2_result=second,v1_after=[b.hex() for b in first_after],
                    v2_after=[b.hex() for b in second_after]))
                assert second == first == expected and second_after == first_after == expected_after, (case['name'],'v2',detail)
                previous = case['name']
            if current is not None:
                retire()
        loaded = {}
        for label, (_,_,address,before) in zip(('v1','v2'),graphs,strict=True):
            after = C.string_at(address,len(before)); assert after == before
            (output/(label+'-loaded-text-after.bin')).write_bytes(after)
            loaded[label] = dict(bytes=len(before),sha256=sha(before),entire_text_unchanged=True)
        assert counts == dict(v1=446,v2=446)
        old_bound = old_native['stack']['exports'][reference.native.author.EXPORT]
        new_bound = built['stack']['exports'][native.author.EXPORT]
        assert new_bound['required'] < old_bound['required'] <= 65536
        report.update(status='PASS',sources=sources,actual_subject_calls=892,actual_entry_calls=counts,
            native_library=built['library'],v1_native_reference=old['native_report'],
            v1_native_library=old_native['library'],loaded_text=loaded,
            source_qualified_provider_call_order=True,independent_internal_call_count_observed=False,
            same_buffers_and_all_full_roots_equal=True,stack_comparison=dict(
                v1_required=old_bound['required'],v2_required=new_bound['required'],
                required_reduction=old_bound['required']-new_bound['required'],
                actual_chain_reduction=old_bound['bytes']-new_bound['bytes'],
                fixed_stack_bytes=65536,reserve=4096,multiplier=3))
        report['replay'] = replay(report,old)
    except BaseException as error:
        report['status']='FAIL'; report['error']=repr(error); raise
    finally:
        report['artifacts']=native.inventory(output)
        (output/'report.json').write_bytes(native.author.encoded(report))
    return verify(json.loads((output/'report.json').read_bytes()))


def verify(report):
    assert report['schema']==SCHEMA and report['status']=='PASS'
    output=Path(report['output'])
    for key in ('native_report','v1_host_reference','v1_native_reference'):
        assert identity(report[key]['path'])==report[key]
    old=reference.verify(json.loads(Path(report['v1_host_reference']['path']).read_bytes()))
    assert report['v1_native_reference']==old['native_report']
    old_native=reference.native.verify(json.loads(Path(old['native_report']['path']).read_bytes()))
    built=native.verify(json.loads(Path(report['native_report']['path']).read_bytes()))
    assert report['native_library']==built['library'] and report['v1_native_library']==old_native['library']
    assert old_native['compilers']==built['compilers']
    for role in ('vm_state','paging','owner_v2'):
        assert old_native['objects'][role]['object_sha256']==built['objects'][role]['object_sha256']
    assert set(report['sources'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in report['sources'].items():
        assert identity(ROOT/name)==row and (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    for label,qualified in (('v1',old_native),('v2',built)):
        text=native.elf(Path(qualified['library']['path']).read_bytes())['sections']['.text']['data']
        assert (output/(label+'-loaded-text-before.bin')).read_bytes()==text
        assert (output/(label+'-loaded-text-after.bin')).read_bytes()==text
        assert report['loaded_text'][label]==dict(bytes=len(text),sha256=sha(text),entire_text_unchanged=True)
    old_bound=old_native['stack']['exports'][reference.native.author.EXPORT]
    new_bound=built['stack']['exports'][native.author.EXPORT]
    assert new_bound['required']<old_bound['required']<=65536
    assert report['stack_comparison']==dict(v1_required=old_bound['required'],v2_required=new_bound['required'],
        required_reduction=old_bound['required']-new_bound['required'],
        actual_chain_reduction=old_bound['bytes']-new_bound['bytes'],fixed_stack_bytes=65536,reserve=4096,multiplier=3)
    assert report['replay']==replay(report,old)
    assert report['actual_subject_calls']==892 and report['actual_entry_calls']==dict(v1=446,v2=446)
    assert report['artifacts']==native.inventory(output)
    assert report['source_qualified_provider_call_order'] is report['same_buffers_and_all_full_roots_equal'] is True
    assert report['independent_internal_call_count_observed'] is report['default_runtime_connected'] is False
    assert all(report[k]==0 for k in ('guest_executions','privileged_operations','physical_page_accesses',
        'physical_ownership_grants','actual_cr3_changes'))
    assert report['full_linux_acceptance']=='HOLD'
    return report


def main():
    p=argparse.ArgumentParser()
    for name in ('output','native-report','v1-host-report','verify-report'):
        p.add_argument('--'+name,type=Path)
    args=p.parse_args()
    if args.verify_report:
        result=verify(json.loads(args.verify_report.read_bytes()))
    else:
        assert args.output and args.native_report and args.v1_host_report
        result=run(args.output,args.native_report,args.v1_host_report)
    print(json.dumps(dict(status=result['status'],output=result['output'],
        actual_subject_calls=result['actual_subject_calls'],stack=result['stack_comparison'],
        replay=result['replay']),sort_keys=True))


if __name__=='__main__':
    main()
