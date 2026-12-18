#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify saved588 FIONBIO transport calls and the unchanged140 NONBLOCK cases.

Only files and ELF data are read. No library, callee, kernel or guest executes.
The current106 build and original component inputs retain their actual paths.
"""
from __future__ import annotations
import argparse,hashlib,json,re,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Complete106 transport readback requires assertions')
ROOT=Path(__file__).resolve().parents[1]
_early=argparse.ArgumentParser(add_help=False)
_early.add_argument('--runtime-source-root',type=Path,default=ROOT)
_runtime_arg,_unknown=_early.parse_known_args()
_RUNTIME_ROOT=_runtime_arg.runtime_source_root.resolve()
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools'),str(_RUNTIME_ROOT/'tests'),str(_RUNTIME_ROOT/'tools')]
import build_disk_init_fionbio_runtime as runtime
import test_disk_init_fionbio_transport as producer
import test_disk_init_nonblock_transport as original
import test_disk_init_fionbio_runtime as guest
import check_disk_init_nonblock_saved_components as saved
SCHEMA='heptakernel.nonblock106-preserved140-transport.v1'
COMPONENT_SCHEMA='heptakernel.disk-init-fionbio-transport-component.v2'
MASK=(1<<64)-1
GUARD=b'\xa7'*64
SENTINELS=(0x0123456789abcdef,0xfedcba9876543210,0x8877665544332211,
    0x1122334455667788,0x8000000000000001,0xffff00000000ffff)
BEGIN=(1,16,1<<32,(1<<32)|16,1<<63,MASK,MASK-21)
BRIDGE=(0,16,18,0x7fffffff,0x80000000,0xffffffff,1<<32,(1<<32)|16,MASK)
END=(0,16,18,1<<32,(1<<32)|16,1<<63,MASK)
DECLINE=0xffffffa1
DECLINES=(DECLINE,(1<<32)|DECLINE,(MASK^0xffffffff)|DECLINE)
HANDLED=(0,1,2,3,4,5,6,17,0x7fffffff,0x80000000,0xffffffff,1<<32,(1<<32)|17,MASK)
sha,identity=runtime.sha,runtime.identity

def load(value):
    if isinstance(value,(str,Path)):return saved._json(Path(value).resolve())
    assert type(value) is dict
    return value

def cases():
    for relocate in (False,True):
        for begin in BEGIN:
            yield dict(begin=begin,fionbio=MASK,bridge=MASK,end=0,relocate=relocate)
        for fionbio in DECLINES:
            for bridge in BRIDGE:
                for end in END:
                    yield dict(begin=0,fionbio=fionbio,bridge=bridge,end=end,relocate=relocate)
        for fionbio in HANDLED:
            assert fionbio&0xffffffff!=DECLINE
            for end in END:
                yield dict(begin=0,fionbio=fionbio,bridge=MASK,end=end,relocate=relocate)

def original_cases():
    for relocate in (False,True):
        for begin in BEGIN:
            yield dict(begin=begin,bridge=MASK,end=0,relocate=relocate)
        for bridge in BRIDGE:
            for end in END:
                yield dict(begin=0,bridge=bridge,end=end,relocate=relocate)

def words(values):
    assert type(values) is list
    assert all(type(value) is int and 0<=value<=MASK for value in values)
    return values

def verify_traces(observed,symbols):
    assert set(observed)=={'seed','calls'}
    assert type(observed['seed']) is str and re.fullmatch('[0-9a-f]{64}',observed['seed'])
    seed=bytes.fromhex(observed['seed'])
    expected=list(cases());traces=observed['calls']
    assert list(producer.cases())==expected and len(expected)==len(traces)==588
    assert list(original.cases())==list(original_cases())
    selected=[];indices=[];allocation=None
    for index,(case,row) in enumerate(zip(expected,traces,strict=True)):
        assert set(row)=={'case','returned','choice','order','call_counts','arguments',
            'top','final','pointers','context_pointer','user_pointer','slot_pointer_after',
            'delegated_to_original_provider','complete_root_comparisons',
            'full_payload_and_both_guard_regions_equal'}
        assert row['case']==case and type(case['relocate']) is bool
        words([case[key] for key in ('begin','fionbio','bridge','end')])
        pointers=words(row['pointers']);assert len(pointers)==4
        context,user,top=row['context_pointer'],row['user_pointer'],row['top']
        words([context,user,top,row['returned'],row['choice'],row['order'],row['slot_pointer_after']])
        assert all(value>=64 and value%16==0 for value in [*pointers,context,user])
        assert user%4096==0 and top>8 and top%16==0
        base=pointers[0]-64-symbols['transport_raw0'];assert base>=0
        assert pointers==[base+symbols['transport_raw'+str(i)]+64 for i in range(4)]
        assert context==base+symbols['transport_context_backing']+64
        assert user==base+symbols['transport_user_backing']+64==base+symbols['user_first']
        assert symbols['user_second']==symbols['user_first']+4096
        current=(tuple(pointers),context,user)
        if allocation is None:allocation=current
        assert current==allocation
        ranges=[(p-64,p+224) for p in pointers]+[(user-64,user+8256),
            (context-64,context+122944),(base+symbols['transport_slot_backing'],
                base+symbols['transport_slot_backing']+136)]
        ranges.sort()
        assert all(0<=a<b<=MASK for a,b in ranges)
        assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
        begin_failed=case['begin']!=0
        delegated=not begin_failed and case['fionbio']&0xffffffff==DECLINE
        choice=3 if begin_failed else (1 if case['end']==0 else 2 if case['end']==16 else 3)
        suffix={1:5,2:6,3:7}[choice]
        order=0x17 if begin_failed else ((0x1234 if delegated else 0x124)<<4)|suffix
        returned=case['begin'] if begin_failed else case['end']
        counts=[1,0,0,0] if begin_failed else [1,1,1,1] if delegated else [1,1,0,1]
        assert (row['returned'],row['choice'],row['order'])==(returned,choice,order)
        assert words(row['call_counts'])==counts and words(row['final'])==[returned,top,*SENTINELS]
        assert row['delegated_to_original_provider'] is delegated
        arguments=row['arguments'];assert type(arguments) is list and len(arguments)==4
        assert all(len(words(arg))==8 for arg in arguments)
        assert arguments[0][:4]==[pointers[0],160,context,122880]
        assert arguments[0][6:]==[top-8,case['begin']]
        if begin_failed:
            assert arguments[1]==arguments[2]==arguments[3]==[0]*8
        else:
            frame=pointers[1] if case['relocate'] else pointers[0]
            assert arguments[1][:6]==[frame,160,user,8192,context,122880]
            assert arguments[1][6:]==[top-8,case['fionbio']]
            if delegated:
                frame=pointers[2] if case['relocate'] else pointers[0]
                assert arguments[2][:6]==[frame,160,0x600000,4096,context,122880]
                assert arguments[2][6:]==[top-8,case['bridge']]
            else:assert arguments[2]==[0]*8
            frame=pointers[3 if delegated else 2] if case['relocate'] else pointers[0]
            status=case['bridge'] if delegated else case['fionbio']
            assert arguments[3][:5]==[frame,160,context,122880,status&0xffffffff]
            assert arguments[3][6:]==[top-8,case['end']]
        slot_index=1 if begin_failed else 3 if delegated else 2
        assert row['slot_pointer_after']==(pointers[slot_index] if case['relocate'] else pointers[0])
        assert row['full_payload_and_both_guard_regions_equal'] is True
        root_hashes=[]
        for n,size in enumerate((160,160,160,160,8192,122880)):
            payload=hashlib.shake_256(seed+struct.pack('<QQ',index,n)).digest(size)
            raw=GUARD+payload+GUARD
            root_hashes.append(dict(bytes=len(raw),sha256=sha(raw)))
        assert row['complete_root_comparisons']==root_hashes
        if begin_failed or case['fionbio']==DECLINE:
            selected.append({key:case[key] for key in ('begin','bridge','end','relocate')})
            indices.append(index)
    assert selected==list(original_cases()) and len(indices)==140
    assert len(set(indices))==140
    assert sum(bool(case['begin']) for case in expected)==14
    assert sum(row['delegated_to_original_provider'] for row in traces)==378
    return dict(status='VERIFIED',calls=588,begin_refusals=14,original_provider_calls=378,
        fionbio_handled_or_diagnostic_calls=196,original140_indices=indices,
        original140_cases=selected,original140_begin_refusals=14,original140_provider_cases=126,
        original_scalar_matrix_exactly_preserved=True,current106_callback_used=True,
        complete_root_hashes_recomputed=588*6,root_payload_bytes=588*(4*160+8192+122880),
        recorded_guard_bytes=588*7*128,seed=seed.hex(),slot_pointer_recomputed=True,
        slot_guards_bound_by_original_saved_assertion=True,
        unconstrained_argument_registers_not_invented=True)

def source_paths():
    return {Path(__file__).resolve(),Path(producer.__file__).resolve(),
        Path(original.__file__).resolve(),Path(guest.__file__).resolve(),
        Path(saved.__file__).resolve(),Path(producer.binding.__file__).resolve(),
        producer.BOOT.resolve(),producer.runtime.BOOT.resolve()}

def verify_component(value,*,required_runtime_root=None):
    """Recompute saved component evidence; optionally require current frozen roots."""
    report=load(value);output=Path(report['output']).resolve()
    assert load(output/'report.json')==report
    report_identity=identity(output/'report.json')
    assert report['schema']==COMPONENT_SCHEMA and report['status']=='PASS'
    assert report['runtime_qualified'] is False and report['full_linux_acceptance']=='HOLD'
    assert report['explicit_callee_test_doubles'] is True
    for key in ('real_hia_owner_executions','original_runtime_image_executions',
                'privileged_calls','guest_executions'):
        assert report[key]==0
    assert report['native_ordinary_semantics_qualified'] is report['pc_q35_execution_qualified'] is False
    assert (report['host_transport_calls'],report['begin_refusal_cases'],
            report['original_provider_cases'],report['fionbio_handled_or_diagnostic_cases'])==(588,14,378,196)
    before=saved._files(output)
    names={'report.json','transport.S','transport.o','transport.so','traces.json',
        'command-0.stdout','command-0.stderr','command-1.stdout','command-1.stderr'}
    assert set(before)==names
    for item in report['source_inputs'].values():saved._bound(item)
    for name,item in report['source_inputs'].items():assert name==item['path']
    for item in report['tools'].values():saved._bound(item)
    assert set(report['tools'])=={'cc','ld','python'}
    for key,name in (('fixture_source','transport.S'),('fixture_object','transport.o'),
                     ('fixture_library','transport.so'),('traces','traces.json')):
        saved._bound(report[key],output/name);assert report[key]==before[name]
    assert (output/'transport.S').read_bytes()==producer.fixture_source()
    assert report['production_fragment_sha256']==sha(producer.production_fragment().encode())
    authored=report['source_binding']
    for key in ('original','candidate'):saved._bound(authored[key])
    raw=Path(authored['original']['path']).read_bytes()
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==authored['original_git_blob']==producer.BASE_BOOT_GIT_BLOB
    candidate=Path(authored['candidate']['path']).read_bytes()
    assert candidate==producer.BOOT.read_bytes()
    assert authored['original']['sha256']==identity(producer.runtime.BOOT)['sha256']
    first,last=b'nonblock_begin_guard_return:\n',b'bridge_arguments_site:\n'
    assert candidate.count(first)==candidate.count(last)==1
    start,end=candidate.index(first)+len(first),candidate.index(last)
    assert candidate[:start]+candidate[end:]==raw
    assert authored['insertion_bytes']==end-start and authored['insertion_sha256']==sha(candidate[start:end])
    assert authored['exact_original_restored_after_removing_one_insertion'] is True
    if required_runtime_root is not None:
        root=Path(required_runtime_root).resolve()
        assert producer.BOOT.resolve()==root/'arch/x86_64/disk_init_fionbio_boot.S'
        assert authored['candidate']==identity(producer.BOOT)
        assert authored['original']==identity(producer.runtime.BOOT)
        for path in (Path(producer.__file__).resolve(),Path(producer.binding.__file__).resolve(),
                     producer.BOOT.resolve(),producer.runtime.BOOT.resolve()):
            assert path.is_relative_to(root)
            assert report['source_inputs'][str(path)]==identity(path)
    obj,lib=(output/'transport.o').read_bytes(),(output/'transport.so').read_bytes()
    for raw,kind in ((obj,1),(lib,3)):
        assert raw[:7]==b'\x7fELF\x02\x01\x01' and len(raw)>=64
        assert struct.unpack_from('<HH',raw,16)==(kind,62)
    saved._elf_text(obj)
    parsed=runtime.elf(lib)
    symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    binding=producer.binding.bind_callback(output/'transport.so',output/'transport.so',symbols,runtime.elf)
    assert binding==report['production_transport_binding']
    assert binding['bytes']==172 and binding['provider_roots']==[160,8192,122880]
    assert binding['original_provider_roots']==[160,4096,122880]
    assert (binding['begin_status_bits'],binding['provider_status_bits'],binding['end_status_bits'])==(64,32,64)
    traces=verify_traces(load(output/'traces.json'),symbols)
    assert report['root_payload_bytes_compared']==traces['root_payload_bytes']
    assert report['root_guard_bytes_compared']==traces['recorded_guard_bytes']
    for key in ('full_u64_begin_and_end_results','provider_result_zero_extended_from_u32',
            'private_decline_compared_as_u32','caller_saved_registers_clobbered_by_doubles',
            'root_reload_tested_after_captured_slot_changes','terminal_and_fatal_selection_after_end',
            'callee_saved_registers_preserved','original_stack_pointer_restored',
            'whole_loaded_fixture_text_reread','two_legacy_pages_reloaded_and_preserved',
            'historical_command_log_identity_bound'):
        assert report[key] is True
    commands=saved._commands(report,output)
    assert commands['historical_command_log_identity_bound'] is True
    assert saved._files(output)==before and identity(output/'report.json')==report_identity
    return dict(status='VERIFIED',component_report=report_identity,artifacts=before,
        trace_recomputation=traces,commands=commands,source_inputs=report['source_inputs'],
        production_transport_binding=binding,complete_artifact_set_reread=True,
        original_component_host_calls=588,retained_original_NONBLOCK_calls=140,
        historical_command_log_identity_bound=True,shared_libraries_loaded=0,
        new_native_executions=0,new_guest_executions=0,runtime_qualified=False)

def runtime_binding(built,component):
    guest.require_candidate(built)
    assert runtime.ROOT==Path(producer.__file__).resolve().parents[1]
    assert component['source_binding']['candidate']==built['source_inputs']['arch/x86_64/disk_init_fionbio_boot.S']
    native=built['native_fionbio_callback_binding'];fixture=component['production_transport_binding']
    fields=('kind','bytes','native_exports','provider_roots','original_provider_roots',
        'legacy_user_window','two_complete_legacy_pages','begin_root_bytes','begin_machine_words',
        'end_machine_words','provider_machine_words','private_decline_u32','private_decline_only_delegation',
        'request_decisions_in_hia','begin_status_bits','end_status_bits','provider_status_bits',
        'raw_frame_reloaded_before_each_call','all_argument_roots_reloaded',
        'original_provider_only_after_private_decline','successful_begin_always_reconciled',
        'all_provider_returns_reconciled_before_selection','terminal_status','normal_status',
        'other_full_u64_end_status_fatal','added_stack_saves',
        'complete_native_and_stack_binding_separately_required')
    assert {key:native[key] for key in fields}=={key:fixture[key] for key in fields}
    assert [(row['name'],len(bytes.fromhex(row['bytes_hex']))) for row in native['parts']]==[
        (row['name'],len(bytes.fromhex(row['bytes_hex']))) for row in fixture['parts']]
    return dict(status='BOUND',runtime_image=built['executable']['image'],
        runtime_linked=built['executable']['linked'],current_callback=native,
        component_callback=fixture,identical_authored_callback_source=True,
        exact_independent_ELF_binding_in_both_contexts=True,
        addresses_not_conflated_between_host_fixture_and_kernel=True,
        runtime_image_executions_by_transport=0)

def verify_saved(value,built=None):
    report=load(value)
    output=Path(report['output']).resolve()
    assert load(output/'report.json')==report
    assert report['schema']==SCHEMA and report['status']=='PASS'
    assert report['runtime_qualified'] is False and report['full_linux_acceptance']=='HOLD'
    assert report['new_native_executions']==report['new_guest_executions']==0
    if built is None:built=runtime.verify_runtime(report['runtime_report']['path'])
    guest.require_candidate(built)
    saved._bound(report['runtime_report'])
    assert load(report['runtime_report']['path'])==built
    assert report['runtime_image']==built['executable']['image']
    assert report['runtime_linked']==built['executable']['linked']
    saved._bound(report['component_report'])
    component=load(report['component_report']['path'])
    checked=verify_component(component,required_runtime_root=runtime.ROOT)
    assert checked==report['component_readback']
    assert runtime_binding(built,component)==report['current_runtime_callback_binding']
    assert set(report['source_inputs'])=={str(path) for path in source_paths()}
    for name,item in report['source_inputs'].items():assert identity(name)==item
    assert report['original_NONBLOCK_calls']==140 and report['complete_FIONBIO_calls']==588
    return dict(status='VERIFIED',schema=SCHEMA,original_NONBLOCK_calls=140,
        complete_FIONBIO_calls=588,component_report=report['component_report'],
        runtime_report=report['runtime_report'],source_inputs=report['source_inputs'],
        complete_saved_component_recomputed=True,shared_libraries_loaded=0,
        new_native_executions=0,new_guest_executions=0,runtime_qualified=False)

def run(runtime_report,component_report,output):
    runtime_report=Path(runtime_report).resolve();component_report=Path(component_report).resolve()
    built=runtime.verify_runtime(runtime_report);guest.require_candidate(built)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),
        runtime_report=identity(runtime_report),runtime_image=built['executable']['image'],
        runtime_linked=built['executable']['linked'],component_report=identity(component_report),
        new_native_executions=0,new_guest_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        sources={str(path):identity(path) for path in sorted(source_paths())}
        component=load(component_report)
        checked=verify_component(component,required_runtime_root=runtime.ROOT)
        match=runtime_binding(built,component)
        assert identity(runtime_report)==report['runtime_report']
        assert identity(component_report)==report['component_report']
        report.update(status='PASS',source_inputs=sources,component_readback=checked,
            current_runtime_callback_binding=match,original_NONBLOCK_calls=140,
            complete_FIONBIO_calls=588)
        (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
        report['saved_readback']=verify_saved(report,built)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-only',type=Path)
    parser.add_argument('--runtime-source-root',type=Path,default=_RUNTIME_ROOT)
    for name in ('runtime-report','component-report','output'):parser.add_argument('--'+name,type=Path)
    args=parser.parse_args()
    if args.verify_only:
        assert all(getattr(args,name) is None for name in ('runtime_report','component_report','output'))
        result=verify_saved(args.verify_only)
    else:
        assert all(getattr(args,name) is not None for name in ('runtime_report','component_report','output'))
        result=run(args.runtime_report,args.component_report,args.output)
    print(json.dumps({key:result[key] for key in ('status','original_NONBLOCK_calls','complete_FIONBIO_calls','runtime_qualified')},sort_keys=True))

if __name__=='__main__':main()
