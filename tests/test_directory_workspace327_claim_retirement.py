#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run or replay complete ordinary-root observations of the 327-page graph.

Saved verification rereads complete original buffers and reevaluates independent
models. It performs no HIA compilation, native gate call or subject invocation.
"""
from __future__ import annotations
import argparse,collections,copy,hashlib,json,lzma,platform,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Native observations require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_claim_retirement_runtime_support as support
native,cases=support.native,support.cases
sha,identity,write_json=support.sha,support.identity,support.write_json
SCHEMA='heptakernel.directory-workspace327-claim-retirement-native-observations.v1'
SAVED_SCHEMA='heptakernel.directory-workspace327-claim-retirement-saved-observations.v1'
SAMPLE_NAMES={row[1] for row in support.CONTROL_PLANS}
MAX_TRACE_LINE=65536

def _scope():
    return dict(guest_executions=0,privileged_subject_operations=0,physical_page_accesses=0,
        physical_RAM_ownership_qualified=False,physical_zero_before_publish_qualified=False,
        actual_both_CR3_roots_bound=False,workspace_lease_qualified=False,retirement_qualified=False,
        default_runtime_changed=False,syscall_completions=0,full_linux_acceptance='HOLD',
        dynamic_import_invocations_measured=False,ordinary_allocated_buffers_only=True,
        activation_object_executed=False)

def _read_report(path):
    path=Path(path).resolve();raw=path.read_bytes()
    receipt=dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    report=json.loads(raw);assert path.read_bytes()==raw
    return report,receipt,raw

def _resolve_build(args,output):
    if args.build_report:
        result,receipt,raw=_read_report(args.build_report)
        native.verify(result)
        assert Path(receipt['path']).read_bytes()==raw
        return result,receipt,False
    result=native.build(output/'build',core_compiler=args.core_compiler,
        views_compiler_dir=args.views_compiler_dir,disjoint_compiler_dir=args.disjoint_compiler_dir)
    path=output/'build/report.json'
    assert json.loads(path.read_bytes())==result
    return result,identity(path),True

def _new_roots(case,retained,allocation_count):
    ids=case['root_ids'];roots=[]
    for index,raw in enumerate(case['roots']):
        key=None if ids is None else ids[index]
        if key is not None and key in retained:
            root=retained[key];root.check()
            assert root.bytes()==raw,(case['name'],key,'retained before bytes')
        else:
            allocation_count+=1;root=support.Root(raw,allocation_count)
            if key is not None:retained[key]=root
        roots.append(root)
    return roots,allocation_count

def _observe(case,sequence,roots,cas,library,journal,result):
    before=tuple(root.bytes() for root in roots);assert before==case['roots']
    before_refs=[cas.put(raw) for raw in before]
    before_guards=[[cas.put(raw) for raw in root.guards()] for root in roots]
    expected,after_expected,info=cases.expected(case)
    args=[]
    for root,length in zip(roots,case['lengths'],strict=True):args.extend((root.address,length))
    event=dict(event='ENTER',sequence=sequence,name=case['name'],entry=case['entry'],
        lengths_decimal=[str(n) for n in case['lengths']],addresses_hex=[hex(root.address) for root in roots])
    journal.write(json.dumps(event,sort_keys=True)+'\n');journal.flush()
    result['actual_subject_call_attempts']+=1
    returned=library.functions[case['entry']](*args)
    result['actual_subject_returns']+=1
    event=dict(event='RETURN',sequence=sequence,name=case['name'],entry=case['entry'],
        return_u64_decimal=str(returned))
    journal.write(json.dumps(event,sort_keys=True)+'\n');journal.flush()
    actual=tuple(root.bytes() for root in roots)
    row=dict(schema='heptakernel.directory-workspace327-claim-retirement-native-observation.v1',sequence=sequence,
        name=case['name'],entry=case['entry'],category=case['category'],
        lengths_decimal=[str(n) for n in case['lengths']],return_u64_decimal=str(returned),
        before=before_refs,after=[cas.put(raw) for raw in actual],
        guards_before=before_guards,guards_after=[[cas.put(raw) for raw in root.guards()] for root in roots],
        allocation_indices=[root.index for root in roots],addresses_hex=[hex(root.address) for root in roots],
        root_ids=None if case['root_ids'] is None else list(case['root_ids']),release_ids=list(case['release_ids']),
        expected_model_stage=info['stage'],normal_return_observed=True,physical_address_authority_inferred=False)
    return row

def run(args):
    output=Path(args.output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='RUNNING',output=str(output),**_scope(),
        actual_subject_call_attempts=0,actual_subject_returns=0,qualified_subject_observations=0,
        actual_hia_compiler_processes=None,actual_native_gate_calls=None,
        synthetic_observation_controls=0,source_inputs={},python_version=sys.version,
        python=identity(Path(sys.executable).resolve()))
    write_json(output/'report.json',result)
    library=None;start=time.monotonic()
    try:
        result['observer_binding']=support.source_binding()
        result['source_inputs']=support.snapshot_sources(output)
        built,build_receipt,created=_resolve_build(args,output)
        result.update(build_report=build_receipt,build_created_in_this_invocation=created,
            upstream_build_actual_hia_compiler_processes=built['actual_hia_compiler_processes'],
            upstream_build_actual_native_gate_calls=built['actual_native_gate_calls'],
            actual_hia_compiler_processes=built['actual_hia_compiler_processes'] if created else 0,
            actual_native_gate_calls=built['actual_native_gate_calls'] if created else 0)
        write_json(output/'report.json',result)
        # Keep this additional original gate compilation/call batch explicit.
        previous_compiles=result['actual_hia_compiler_processes'];previous_gates=result['actual_native_gate_calls']
        result.update(actual_hia_compiler_processes=None,actual_native_gate_calls=None,
            pending_gate_stage=True,known_prior_compiler_processes=previous_compiles,known_prior_native_gate_calls=previous_gates)
        write_json(output/'report.json',result)
        gate_result=support.gate_controls(built,output/'negative-gates')
        result['negative_gates']=gate_result
        result['actual_hia_compiler_processes']=previous_compiles+gate_result['actual_hia_compiler_processes']
        result['actual_native_gate_calls']=previous_gates+gate_result['actual_native_gate_calls']
        result['pending_gate_stage']=False
        support.verify_gate_controls(gate_result,built,output/'negative-gates')
        cas=support.CAS(output,create=True);retained={};allocation_count=0;samples={}
        entries=collections.Counter();categories=collections.Counter();returns=collections.Counter();seen=set()
        library=support.FrozenLibrary(built['shared_library'],built)
        (output/'loaded-text.before.bin').write_bytes(support.C.string_at(library.base+library.section['address'],library.section['size']))
        with lzma.open(output/'observations.jsonl.xz','wt',encoding='utf-8',preset=0) as trace, (output/'invocations.jsonl').open('x') as journal:
            for sequence,case in enumerate(cases.cases(),1):
                assert case['name'] not in seen;seen.add(case['name'])
                result['current_case']=case['name']
                roots,allocation_count=_new_roots(case,retained,allocation_count)
                if sequence%128==1:library.reread()
                row=_observe(case,sequence,roots,cas,library,journal,result)
                trace.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n');trace.flush()
                support.observation_matches(case,row,cas)
                assert row['sequence']==sequence
                result['qualified_subject_observations']+=1
                entries[case['entry']]+=1;categories[case['category']]+=1;returns[row['return_u64_decimal']]+=1
                if case['name'] in SAMPLE_NAMES:samples[case['name']]=(case,copy.deepcopy(row))
                for key in case['release_ids']:
                    retained[key].check();del retained[key]
                if sequence%128==0:
                    result.update(entries=dict(entries),categories=dict(categories),returns=dict(returns),allocation_count=allocation_count)
                    write_json(output/'report.json',result)
        assert not retained and seen and len(seen)==support.EXPECTED_CASES
        assert dict(entries)==support.EXPECTED_ENTRIES
        assert result['actual_subject_call_attempts']==result['actual_subject_returns']==result['qualified_subject_observations']==support.EXPECTED_CASES
        assert set(samples)==SAMPLE_NAMES
        result['observation_controls']=support.observation_controls(samples,cas,output)
        support.verify_observation_controls(result['observation_controls'],samples,cas)
        result['synthetic_observation_controls']=3
        library.reread()
        (output/'loaded-text.after.bin').write_bytes(support.C.string_at(library.base+library.section['address'],library.section['size']))
        assert (output/'loaded-text.before.bin').read_bytes()==(output/'loaded-text.after.bin').read_bytes()==library.section['data']
        result['sealed_library']=copy.deepcopy(library.proof)
        library.close()
        result['loaded_text_rereads']=library.readback_count
        result['sealed_library']['loaded_text_before']=identity(output/'loaded-text.before.bin')
        result['sealed_library']['loaded_text_after']=identity(output/'loaded-text.after.bin')
        write_json(output/'sealed-library.json',result['sealed_library'])
        assert result['observer_binding']==support.source_binding()
        support.verify_sources(result)
        assert identity(build_receipt['path'])==build_receipt
        native.verify(json.loads(Path(build_receipt['path']).read_bytes()))
        assert identity(Path(sys.executable).resolve())==result['python']
        result.update(status='PASS',entries=dict(entries),categories=dict(categories),returns=dict(returns),
            allocation_count=allocation_count,unique_names=len(seen),all_retained_roots_released=True,
            actual_native_counts_scope='subject returns and original cap24 gate calls are counted separately; no imported-call telemetry',
            source_inputs_unchanged=True,complete_linked_and_loaded_text_equal=True,
            trace=identity(output/'observations.jsonl.xz'),invocations=identity(output/'invocations.jsonl'))
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:
        if library is not None and not library.closed:
            try:library.close()
            except BaseException as error:result.update(status='FAIL',library_cleanup_error=repr(error))
        result['elapsed_seconds']=time.monotonic()-start
        result['output_files']=support.output_files(output)
        write_json(output/'report.json',result)
    return result

def _iter_lines(path,*,compressed):
    opener=lzma.open if compressed else open
    with opener(path,'rt',encoding='utf-8') as stream:
        while True:
            line=stream.readline(MAX_TRACE_LINE)
            if not line:break
            assert line.endswith('\n') and len(line)<MAX_TRACE_LINE
            yield line,json.loads(line)

def _check_sealed_receipt(original,built):
    proof=original['sealed_library'];output=Path(original['output'])
    assert proof['schema']=='heptakernel.directory-workspace327-claim-retirement-sealed-library.v1'
    assert proof['file']==built['shared_library'] and proof['linux_memfd_seals']==15
    raw=Path(built['shared_library']['path']).read_bytes();parsed=native.elf(raw);text=parsed['sections']['.text']
    assert proof['full_sealed_file_sha256']==sha(raw)
    assert proof['actual_mutation_refusals']==[
        dict(operation=name,errno=1,actual_system_call_rejected=True) for name in ('write-existing','grow','shrink')]
    assert proof['descriptor_retained_for_complete_campaign'] is True
    assert (proof['loaded_text_bytes'],proof['loaded_text_sha256'])==(text['size'],sha(text['data']))
    assert proof['linked_text_binding']==built['native_text_binding']
    for key,name in (('loaded_text_before','loaded-text.before.bin'),('loaded_text_after','loaded-text.after.bin')):
        assert proof[key]==identity(output/name) and (output/name).read_bytes()==text['data']
    assert json.loads((output/'sealed-library.json').read_bytes())==proof
    base=int(proof['load_base_hex'],16);assert hex(base)==proof['load_base_hex']
    assert proof['function_addresses']=={entry:hex(base+parsed['symbols'][name]['value']) for entry,name in cases.EXPORTS.items()}
    assert original['loaded_text_rereads']==1+((support.EXPECTED_CASES-1)//128+1)+2

def saved(args):
    output=Path(args.output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SAVED_SCHEMA,status='FAIL',output=str(output),**_scope(),
        new_hia_compiler_processes=0,new_native_gate_calls=0,new_native_subject_calls=0,
        replayed_observations=0,python_version=sys.version,python=identity(Path(sys.executable).resolve()))
    write_json(output/'report.json',result);start=time.monotonic()
    try:
        original,receipt,original_raw=_read_report(args.verify_only)
        result['original_report']=receipt
        assert original['schema']==SCHEMA and original['status']=='PASS'
        for name,value in _scope().items():assert original[name]==value
        support.verify_output_files(original)
        assert original['observer_binding']==support.source_binding();support.verify_sources(original)
        built,build_receipt,_=_read_report(original['build_report']['path']);assert build_receipt==original['build_report']
        native.verify(built)
        expected_compiles=(built['actual_hia_compiler_processes'] if original['build_created_in_this_invocation'] else 0)+1
        expected_gates=(built['actual_native_gate_calls'] if original['build_created_in_this_invocation'] else 0)+3
        assert (original['actual_hia_compiler_processes'],original['actual_native_gate_calls'])==(expected_compiles,expected_gates)
        assert (original['upstream_build_actual_hia_compiler_processes'],original['upstream_build_actual_native_gate_calls'])==(34,6)
        original_output=Path(original['output'])
        support.verify_gate_controls(original['negative_gates'],built,original_output/'negative-gates')
        _check_sealed_receipt(original,built)
        cas=support.CAS(original_output);samples={};retained={};allocation_count=0;entries=collections.Counter();categories=collections.Counter();returns=collections.Counter()
        trace=iter(_iter_lines(original_output/'observations.jsonl.xz',compressed=True))
        journal=iter(_iter_lines(original_output/'invocations.jsonl',compressed=False))
        assert original['trace']==identity(original_output/'observations.jsonl.xz')
        assert original['invocations']==identity(original_output/'invocations.jsonl')
        with lzma.open(output/'replay.jsonl.xz','wt',encoding='utf-8',preset=0) as replay:
            for sequence,case in enumerate(cases.cases(),1):
                line,row=next(trace);assert row['sequence']==sequence
                code,after,info=support.observation_matches(case,row,cas)
                assert row['expected_model_stage']==info['stage']
                assert row['root_ids']==(None if case['root_ids'] is None else list(case['root_ids']))
                assert row['release_ids']==list(case['release_ids'])
                _,enter=next(journal);_,returned=next(journal)
                assert enter==dict(event='ENTER',sequence=sequence,name=case['name'],entry=case['entry'],
                    lengths_decimal=row['lengths_decimal'],addresses_hex=row['addresses_hex'])
                assert returned==dict(event='RETURN',sequence=sequence,name=case['name'],entry=case['entry'],return_u64_decimal=row['return_u64_decimal'])
                for index,before in enumerate(case['roots']):
                    key=None if case['root_ids'] is None else case['root_ids'][index]
                    if key is not None and key in retained:
                        old=retained[key]
                        assert (old['bytes'],old['allocation_index'],old['address'])==(before,row['allocation_indices'][index],row['addresses_hex'][index])
                    else:
                        allocation_count+=1;assert row['allocation_indices'][index]==allocation_count
                    if key is not None:retained[key]=dict(bytes=after[index],allocation_index=row['allocation_indices'][index],address=row['addresses_hex'][index])
                for key in case['release_ids']:del retained[key]
                entries[case['entry']]+=1;categories[case['category']]+=1;returns[str(code)]+=1
                if case['name'] in SAMPLE_NAMES:samples[case['name']]=(case,copy.deepcopy(row))
                result['replayed_observations']+=1
                replay.write(json.dumps(dict(sequence=sequence,name=case['name'],entry=case['entry'],
                    original_trace_line_sha256=sha(line.encode()),return_u64_decimal=str(code),
                    before_sha256=[ref['sha256'] for ref in row['before']],after_sha256=[ref['sha256'] for ref in row['after']],
                    complete_buffers_and_guards_rechecked=True,new_native_calls=0),sort_keys=True)+'\n')
        assert next(trace,None) is None and next(journal,None) is None and not retained
        assert result['replayed_observations']==support.EXPECTED_CASES==original['unique_names']
        assert (original['actual_subject_call_attempts'],original['actual_subject_returns'],original['qualified_subject_observations'])==(support.EXPECTED_CASES,)*3
        assert dict(entries)==support.EXPECTED_ENTRIES==original['entries']
        assert dict(categories)==original['categories'] and dict(returns)==original['returns']
        assert allocation_count==original['allocation_count'] and original['all_retained_roots_released'] is True
        assert set(samples)==SAMPLE_NAMES
        support.verify_observation_controls(original['observation_controls'],samples,cas)
        assert json.loads((original_output/'observation-controls.json').read_bytes())==original['observation_controls']
        assert original['synthetic_observation_controls']==3
        assert original['source_inputs_unchanged'] is original['complete_linked_and_loaded_text_equal'] is True
        assert original['observer_binding']==support.source_binding();support.verify_sources(original)
        support.verify_output_files(original)
        assert Path(receipt['path']).read_bytes()==original_raw
        assert identity(Path(sys.executable).resolve())==result['python']
        result.update(status='PASS',entries=dict(entries),categories=dict(categories),returns=dict(returns),
            verified_original_gate_refusals=3,replayed_synthetic_observation_controls=3,
            replay=identity(output/'replay.jsonl.xz'),source_inputs_unchanged=True,
            complete_original_artifacts_unchanged=True,complete_observed_buffers_recomputed=True)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:
        result['elapsed_seconds']=time.monotonic()-start
        result['output_files']=support.output_files(output);write_json(output/'report.json',result)
    return result

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',required=True);parser.add_argument('--verify-only');parser.add_argument('--build-report')
    parser.add_argument('--core-compiler');parser.add_argument('--views-compiler-dir');parser.add_argument('--disjoint-compiler-dir')
    args=parser.parse_args()
    if args.verify_only:
        if any((args.build_report,args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir)):
            parser.error('--verify-only rejects compiler/build arguments')
        result=saved(args)
    else:
        supplied=(args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir)
        if args.build_report:
            if any(supplied):parser.error('--build-report rejects compiler arguments')
        elif not all(supplied):parser.error('new build requires all three released compilers or --build-report')
        result=run(args)
    fields=('schema','status','actual_subject_call_attempts','actual_subject_returns','qualified_subject_observations',
        'actual_hia_compiler_processes','actual_native_gate_calls','synthetic_observation_controls',
        'replayed_observations','new_hia_compiler_processes','new_native_gate_calls','new_native_subject_calls',
        'guest_executions','full_linux_acceptance')
    print(json.dumps({name:result[name] for name in fields if name in result},sort_keys=True))
if __name__=='__main__':main()

