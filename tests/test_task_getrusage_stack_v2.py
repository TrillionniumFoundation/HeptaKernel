#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe sequential getrusage with retained independent models and ordinary doubles.

The real privileged transfer library is never loaded. The direct planner
campaign and every getrusage campaign execute native HIA against owned host
buffers; numerical user/physical addresses remain uninterpreted model data.
"""
from __future__ import annotations
import argparse
import collections
import ctypes as C
import gzip
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Stack-v2 observations require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'),str(ROOT/'tools')]
import task_getrusage_stack_v2_build_support as native
import test_task_getrusage_owned_copyout as old_copyout
import test_task_getrusage_owned_frame as old_frame
import test_disk_init_usercopy_plan as planner_oracle

base, author = native.base, native.author
sha, identity, write_json = native.sha, native.identity, native.write_json
SCHEMA = 'heptakernel.task-getrusage-stack-v2-host.v1'
OPS = dict(copyout=('ordinary','planner-double'),frame=('ordinary','planner-double','values-double'))
ALIGNMENTS = dict(copyout=(8,4096,8),frame=(8,4096,8))
GUARDS = (0x93,0xa1,0xb7)
store_blob, read_blob = old_copyout.store_blob, old_copyout.read_blob


def load_graph(row, exported):
    assert not row.get('original_privileged_terminal_linked',False)
    path = Path(row['library']['path']); assert identity(path) == row['library']
    parsed = base.elf(path.read_bytes()); text = parsed['sections']['.text']
    lib = C.CDLL(str(path)); fn = getattr(lib,exported)
    fn.argtypes = [C.c_void_p,C.c_size_t]*3; fn.restype = C.c_uint64
    address = C.cast(fn,C.c_void_p).value
    loaded = dict(address=address-parsed['symbols'][exported]['value']+text['address'],
                  bytes=text['size'],sha256=sha(text['data']))
    assert C.string_at(loaded['address'],loaded['bytes']) == text['data']
    return lib,fn,loaded,text['data']


def host_graph(output, report, role, operation, doubles, caller=None, planner=None):
    folder = Path(output); folder.mkdir(parents=True,exist_ok=False)
    replacement = {'planner-double':'planner','values-double':'values'}.get(operation)
    ordinary = [Path(doubles[r]['path']) if r == replacement else
                Path(planner) if r == 'planner' and planner is not None else
                Path(report['objects'][r]['path']) for r in base.ORDINARY_ROLES]
    ordinary.append(Path(doubles['terminal']['path']))
    assert Path(report['terminal']['object_paths'][0]) not in ordinary
    admission = folder/'ordinary-admission'; admission.mkdir()
    gate = base.linking.admit_and_link(Path(report['compilers']['core']['path']),admission,ordinary,
        exported=author.owned.PLANNER,expected_object_sha256=[sha(p.read_bytes()) for p in ordinary])
    expected_records,expected_calls = ((9,2) if operation == 'ordinary' else (8,1))
    assert (gate['prelink']['objects'],gate['prelink']['records'],gate['prelink']['relocations'],
            gate['prelink']['object_capacity'],gate['prelink']['code']) == (5,expected_records,expected_calls,24,0)
    caller = Path(caller or report['objects'][role]['path'])
    paths = [caller,*ordinary]
    exported = author.owned.EXPORT if role == 'copyout' else author.frame.EXPORT
    linked = base.link_complete(folder/'linked',paths,exported,[sha(p.read_bytes()) for p in paths])
    return dict(role=role,operation=operation,object_paths=list(map(str,paths)),library=linked,
        ordinary_graph=gate,ordinary_admission=str(admission),
        full_text_binding=base.linked_binding(paths,linked['path'],native.EXPORTS[role]),
        caller_binding=base.user_contract.linked_binding(caller.read_bytes(),linked['path'],
            imports=base.CALLER_IMPORTS,exports=native.CALLER_EXPORTS[role]),
        stack=native.measure_stack(linked['path'],native.EXPORTS[role]),
        original_privileged_terminal_linked=False,original_privileged_terminal_calls=0)


def verify_host_graph(row):
    assert identity(row['library']['path']) == row['library']
    role = row['role']; paths = row['object_paths']
    assert base.linked_binding(paths,row['library']['path'],native.EXPORTS[role]) == row['full_text_binding']
    assert base.user_contract.linked_binding(Path(paths[0]).read_bytes(),row['library']['path'],
        imports=base.CALLER_IMPORTS,exports=native.CALLER_EXPORTS[role]) == row['caller_binding']
    assert native.measure_stack(row['library']['path'],native.EXPORTS[role]) == row['stack']
    gate = row['ordinary_graph']['prelink']; directory = Path(row['ordinary_admission'])
    raws = [Path(p).read_bytes() for p in paths[1:]]
    assert (directory/'bundle.bin').read_bytes() == base.linking.bundle(raws)
    assert gate['admitted_object_sha256'] == [sha(raw) for raw in raws]
    for filename,key in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),
                         ('gate-workspace.bin','workspace_sha256')):
        assert sha((directory/filename).read_bytes()) == gate[key]
    assert gate['object_capacity'] == 24 and gate['code'] == 0 and gate['linux_memfd_seals'] == 15
    lock = json.loads((ROOT/'compatibility/hia-view-prelink24-lock.json').read_bytes())
    assert sha((directory/'gate.o').read_bytes()) == lock['object_sha256']
    assert not row['original_privileged_terminal_linked'] and row['original_privileged_terminal_calls'] == 0


def expected(role, before, operation):
    if role == 'copyout':
        result = old_copyout.model(*before,operation)
        after = (before[0],before[1],result['work'])
    else:
        result = old_frame.model(*before,operation)
        after = (result['raw'],result['owners'],result['context'])
    return result,after


def observe_cases(output, report, graphs):
    output = Path(output); output.mkdir(); (output/'roots').mkdir()
    rows = dict(copyout=old_copyout.cases(),frame=old_frame.cases())
    totals = collections.Counter(); counts = collections.Counter()
    loaded = {}
    for key,row in graphs.items():
        role,operation = key.split(':',1)
        exported = author.owned.EXPORT if role == 'copyout' else author.frame.EXPORT
        loaded[key] = load_graph(row,exported)
    trace = output/'observations.jsonl'
    with trace.open('w') as stream:
        for role,cases in rows.items():
            for case in cases:
                operation = case['operation']; key = role+':'+operation
                lib,fn,observation,text = loaded[key]
                data = ((case['request'],case['owners'],case['work']) if role == 'copyout' else
                        (case['raw'],case['owners'],case['context']))
                buffers = [old_copyout.RootBuffer(raw,alignment,guard)
                           for raw,alignment,guard in zip(data,ALIGNMENTS[role],GUARDS,strict=True)]
                old_frame.admit_allocations([b.meta for b in buffers])
                for iteration in range(case['repeat']):
                    before = tuple(b.payload() for b in buffers)
                    original_allocations = [b.full() for b in buffers]
                    prediction,wanted = expected(role,before,operation)
                    assert C.string_at(observation['address'],observation['bytes']) == text
                    actual = fn(*[v for b in buffers for v in (b.address,b.length)])
                    after = tuple(b.payload() for b in buffers)
                    assert actual == prediction['status'],(role,case['name'],actual,prediction['status'])
                    assert after == wanted,(role,case['name'],'complete payload mismatch')
                    assert C.string_at(observation['address'],observation['bytes']) == text
                    if role == 'frame': old_frame.transition_checks(before,after,prediction,operation)
                    record = dict(role=role,name=case['name'],operation=operation,iteration=iteration,
                        actual_status=actual,before=[store_blob(output,x) for x in before],
                        after=[store_blob(output,x) for x in after],
                        full_before=[store_blob(output,x) for x in original_allocations],
                        full_after=[store_blob(output,b.full()) for b in buffers],
                        allocations=[b.meta for b in buffers],
                        model_status=prediction['status'],terminal_double_entries=prediction['terminal_double_entries'])
                    stream.write(json.dumps(record,sort_keys=True)+'\n')
                    counts[key] += 1
                    totals['native_subject_calls'] += 1
                    totals['terminal_double_calls'] += prediction['terminal_double_entries']
                    totals['complete_payload_bytes_compared'] += sum(map(len,before))
                    totals['complete_allocation_bytes_compared'] += sum(b.size for b in buffers)
                    totals['loaded_text_checks'] += 2
    return dict(output=str(output),cases={r:len(v) for r,v in rows.items()},counts=dict(counts),
                totals=dict(totals),trace=identity(trace),loaded={k:v[2] for k,v in loaded.items()})


def planner_campaign(output, report):
    output = Path(output); output.mkdir()
    built = dict(shared_library=report['ordinary_graph']['linked'])
    trace = output/'observations.jsonl.gz'
    with gzip.open(trace,'wt') as stream:
        campaign = planner_oracle.Campaign(built,output,stream)
        before = campaign.loaded_text()
        states = planner_oracle.states()
        planner_oracle.normal_cases(campaign,states)
        planner_oracle.request_cases(campaign,states)
        planner_oracle.owner_cases(campaign,states)
        planner_oracle.interval_samples(campaign,states)
        after = campaign.loaded_text()
    assert before == after
    return dict(output=str(output),counts=dict(campaign.counts),returns=dict(campaign.returns),
                trace=identity(trace),loaded_text=after,
                library=report['ordinary_graph']['linked'],privileged_calls=0,guest_executions=0)


def controls(output, report, doubles):
    output = Path(output); output.mkdir()
    user = Path(report['compilers']['user_views']['path'])
    disjoint = Path(report['compilers']['disjoint']['path'])
    result = {}
    # Wrong planner: deliberately omit the metadata admission result. Keep the
    # complete unchanged ownership provider and all ordinary link admission.
    raw = author.SOURCES['planner'].read_bytes()
    original = b'v1:bool = call(owners) {"function":"uc2_metadata"}'
    assert raw.count(original) == 1
    mutated = raw.replace(original,b'v1:bool = const() {"value":true}')
    wrong = base.compile_pair(output/'planner',disjoint,'wrong-metadata',mutated)
    ordinary = [Path(wrong['path']) if role == 'planner' else Path(report['objects'][role]['path'])
                for role in base.ORDINARY_ROLES]
    admitted = output/'planner'/'admitted'; admitted.mkdir()
    graph = base.linking.admit_and_link(Path(report['compilers']['core']['path']),admitted,ordinary,
        exported=author.owned.PLANNER,expected_object_sha256=[sha(p.read_bytes()) for p in ordinary])
    row = dict(library=identity(graph['linked']['path']),original_privileged_terminal_linked=False)
    lib,fn,loaded,text = load_graph(row,author.owned.PLANNER)
    roots = (planner_oracle.request(),planner_oracle.edited(planner_oracle.fixture(),0,0),bytes(192))
    predicted = planner_oracle.model(*roots)
    buffers = [old_copyout.RootBuffer(x,a,g) for x,a,g in zip(roots,(8,4096,8),GUARDS,strict=True)]
    actual = fn(*[v for b in buffers for v in (b.address,b.length)])
    after = tuple(b.payload() for b in buffers)
    assert actual != predicted['status'] or after[2] != predicted['output']
    assert C.string_at(loaded['address'],loaded['bytes']) == text
    result['planner-metadata-omission'] = dict(compiled=wrong,ordinary_graph=graph,
        inputs=[x.hex() for x in roots],actual_status=actual,expected_status=predicted['status'],
        actual_output_hex=after[2].hex(),model_output_hex=predicted['output'].hex(),detected=True,native_calls=1)

    raw = author.SOURCES['copyout'].read_bytes()
    part = author.functions(raw)['goc2_transfer']
    old = b'compare.eq(accepted_count,'
    assert part.count(old) == 1
    mutated = raw.replace(part,part.replace(old,b'compare.le(accepted_count,'),1)
    wrong = base.compile_pair(output/'copyout',user,'wrong-partial-success',mutated)
    row = host_graph(output/'copyout'/'graph',report,'copyout','ordinary',doubles,caller=wrong['path'])
    case = next(r for r in old_copyout.cases() if r['name'] == '0:partial96')
    result['partial-prefix-success'] = control_call(row,'copyout',case,wrong)

    raw = author.SOURCES['frame'].read_bytes()
    part = author.functions(raw)['gof2_finish']
    old = b'  v1:u64 = const() {"value":0}\n  v2:bool = compare.eq(result,v1)'
    assert part.count(old) == 1
    changed = (b'  v0:u32 = int.cast(result) {"mode":"wrap"}\n'
               b'  v1:u32 = const() {"value":0}\n  v2:bool = compare.eq(v0,v1)')
    mutated = raw.replace(part,part.replace(old,changed),1)
    wrong = base.compile_pair(output/'frame',user,'wrong-status-low32',mutated)
    row = host_graph(output/'frame'/'graph',report,'frame','values-double',doubles,caller=wrong['path'])
    case = next(r for r in old_frame.cases() if r['name'] == 'values-full64:18446744069414584320')
    result['full64-status-truncation'] = control_call(row,'frame',case,wrong)
    return result


def control_call(graph,role,case,compiled):
    export = author.owned.EXPORT if role == 'copyout' else author.frame.EXPORT
    lib,fn,loaded,text = load_graph(graph,export)
    before = ((case['request'],case['owners'],case['work']) if role == 'copyout' else
              (case['raw'],case['owners'],case['context']))
    prediction,wanted = expected(role,before,case['operation'])
    buffers = [old_copyout.RootBuffer(x,a,g) for x,a,g in zip(before,ALIGNMENTS[role],GUARDS,strict=True)]
    old_frame.admit_allocations([b.meta for b in buffers])
    actual = fn(*[v for b in buffers for v in (b.address,b.length)])
    after = tuple(b.payload() for b in buffers)
    assert actual != prediction['status'] or after != wanted
    assert C.string_at(loaded['address'],loaded['bytes']) == text
    return dict(compiled=compiled,graph=graph,role=role,name=case['name'],operation=case['operation'],
                inputs=[x.hex() for x in before],actual_after=[x.hex() for x in after],
                actual_status=actual,expected_status=prediction['status'],detected=True,native_calls=1)


def run(native_report, output):
    output = Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    result = dict(schema=SCHEMA,status='STARTED',output=str(output),privileged_host_calls=0,
                  guest_executions=0,actual_user_bytes_copied=0,live_accounting_acquired=False,
                  default_runtime_qualified=False,production_library_loaded=False,full_linux_acceptance='HOLD')
    try:
        report = native.verify(json.loads(Path(native_report).read_bytes()))
        result['native_report'] = identity(native_report)
        compiler = Path(report['compilers']['disjoint']['path'])
        sources = dict(terminal=base.terminal_double_source(),planner=base.planner_double_source(),
                       values=native.old_frame.values_double_source())
        doubles = {r:base.compile_pair(output/'doubles',compiler,r,data) for r,data in sources.items()}
        result['doubles'] = doubles
        graphs = {role+':'+operation:host_graph(output/'graphs'/(role+'-'+operation),report,role,operation,doubles)
                  for role,ops in OPS.items() for operation in ops}
        result['graphs'] = graphs
        result['getrusage'] = observe_cases(output/'getrusage',report,graphs)
        result['planner'] = planner_campaign(output/'planner',report)
        result['controls'] = controls(output/'controls',report,doubles)
        result['source_check_after'] = base.check_inputs(report['source_inputs'],report['output'])
        for row in graphs.values(): verify_host_graph(row)
        result.update(status='PASS',native_subject_calls=result['getrusage']['totals']['native_subject_calls']+
            result['planner']['counts']['native_entry_calls'],
            compiled_control_calls=sum(row['native_calls'] for row in result['controls'].values()))
    except BaseException as error:
        result.update(status='FAIL',error=repr(error)); raise
    finally:
        write_json(output/'report.json',result)
    return result


def verify_saved(path):
    result = json.loads(Path(path).read_bytes()); output = Path(result['output'])
    assert result['schema'] == SCHEMA and result['status'] == 'PASS'
    assert identity(result['native_report']['path']) == result['native_report']
    report = native.verify(json.loads(Path(result['native_report']['path']).read_bytes()))
    assert result['source_check_after'] == base.check_inputs(report['source_inputs'],report['output'])
    for row in result['graphs'].values(): verify_host_graph(row)
    observations = result['getrusage']; directory = Path(observations['output'])
    assert identity(observations['trace']['path']) == observations['trace']
    counts = collections.Counter(); totals = collections.Counter(); reuse = {}
    cases = {role:{case['name']:case for case in (old_copyout.cases() if role == 'copyout' else old_frame.cases())}
             for role in OPS}
    for record in (json.loads(line) for line in Path(observations['trace']['path']).read_text().splitlines()):
        role,op,name = record['role'],record['operation'],record['name']
        case = cases[role][name]; assert case['operation'] == op
        before = tuple(read_blob(directory,row) for row in record['before'])
        after = tuple(read_blob(directory,row) for row in record['after'])
        initial = ((case['request'],case['owners'],case['work']) if role == 'copyout' else
                   (case['raw'],case['owners'],case['context']))
        index,last = reuse.get((role,name),(0,initial))
        assert record['iteration'] == index and before == last and index < case['repeat']
        prediction,wanted = expected(role,before,op)
        assert record['actual_status'] == record['model_status'] == prediction['status'] and after == wanted
        assert record['terminal_double_entries'] == prediction['terminal_double_entries']
        old_frame.admit_allocations(record['allocations'])
        for which,roots in (('before',before),('after',after)):
            for meta,root,stored in zip(record['allocations'],roots,record['full_'+which],strict=True):
                raw = read_blob(directory,stored); at = meta['offset']; size = meta['bytes']
                assert len(raw) == meta['allocation_bytes'] and len(root) == size
                assert raw == bytes([meta['guard']])*at+root+bytes([meta['guard']])*(len(raw)-at-size)
        reuse[(role,name)] = (index+1,after)
        counts[role+':'+op] += 1; totals['native_subject_calls'] += 1
        totals['terminal_double_calls'] += prediction['terminal_double_entries']
        totals['complete_payload_bytes_compared'] += sum(map(len,before))
        totals['complete_allocation_bytes_compared'] += sum(m['allocation_bytes'] for m in record['allocations'])
        totals['loaded_text_checks'] += 2
    assert set(reuse) == {(role,name) for role,rows in cases.items() for name in rows}
    assert all(n == cases[role][name]['repeat'] for (role,name),(n,_) in reuse.items())
    assert dict(counts) == observations['counts'] and dict(totals) == observations['totals']
    planner = result['planner']; assert identity(planner['trace']['path']) == planner['trace']
    count = 0
    with gzip.open(planner['trace']['path'],'rt') as stream:
        for line in stream:
            record = json.loads(line)
            roots = [Path(row['path']).read_bytes() for row in record['before']]
            observed = [Path(row['path']).read_bytes() for row in record['after']]
            for raw,row in zip(roots+observed,record['before']+record['after'],strict=True):
                assert sha(raw) == row['sha256'] and len(raw) == row['bytes']
            prediction = planner_oracle.model(*roots)
            assert record['status'] == prediction['status'] and observed[:2] == roots[:2]
            assert observed[2] == prediction['output'] and record['expected_output_sha256'] == sha(observed[2])
            count += 1
    assert count == planner['counts']['native_entry_calls']
    for name,row in result['controls'].items():
        assert row['detected'] and row['native_calls'] == 1
        assert identity(row['compiled']['path'])['sha256'] == row['compiled']['object_sha256']
        if 'graph' in row:
            verify_host_graph(row['graph'])
            before = tuple(bytes.fromhex(x) for x in row['inputs'])
            prediction,wanted = expected(row['role'],before,row['operation'])
            actual_after = tuple(bytes.fromhex(x) for x in row['actual_after'])
            assert row['expected_status'] == prediction['status']
            assert row['actual_status'] != prediction['status'] or actual_after != wanted
        else:
            prediction = planner_oracle.model(*(bytes.fromhex(x) for x in row['inputs']))
            assert prediction['status'] == row['expected_status']
            assert prediction['output'].hex() == row['model_output_hex']
            assert row['actual_status'] != prediction['status'] or row['actual_output_hex'] != row['model_output_hex']
    assert result['native_subject_calls'] == count+totals['native_subject_calls']
    assert result['compiled_control_calls'] == len(result['controls']) == 3
    assert result['privileged_host_calls'] == result['guest_executions'] == result['actual_user_bytes_copied'] == 0
    assert not result['production_library_loaded'] and not result['default_runtime_qualified']
    return dict(status='PASS_SAVED_READBACK',verified_subject_calls=result['native_subject_calls'],
                verified_compiled_control_calls=3,native_entries_added=0,privileged_calls_added=0,
                guest_executions_added=0)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--native-report',type=Path); p.add_argument('--output',type=Path)
    p.add_argument('--verify-only',type=Path); args = p.parse_args()
    result = verify_saved(args.verify_only) if args.verify_only else run(args.native_report,args.output)
    print(json.dumps({key:result[key] for key in ('status','native_subject_calls','compiled_control_calls',
        'privileged_host_calls','guest_executions','verified_subject_calls','verified_compiled_control_calls',
        'native_entries_added') if key in result},sort_keys=True))


if __name__ == '__main__': main()
