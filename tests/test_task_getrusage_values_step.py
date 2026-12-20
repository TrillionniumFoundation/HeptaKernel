#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guarded real-native and independent saved verification of getrusage values."""
from __future__ import annotations
import argparse, collections, ctypes as C, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_getrusage_values_step_build_support as native
import task_getrusage_values_step_oracle as oracle
import test_task_rusage_values as retained
sha,identity,write_json=native.sha,native.identity,native.write_json
json_line,append_line,read_lines=retained.json_line,retained.append_line,retained.read_lines
Root,envelope=retained.Root,retained.envelope
OPS=('production',*native.CONTROLS)
SEED=bytes.fromhex('8a1b20261220'*5+'0000')
SCHEMA='heptakernel.task-getrusage-values-step-host.v1'
EXPECTED_COUNTS={'production':211,'snapshot-high':12}
TOTAL=223


def scope():
    return dict(actual_wait4_calls=0,actual_getrusage_calls=0,real_scheduler_samples=0,
        default_syscalls_qualified=False,current_task_authority_authenticated=False,
        guest_executions=0,user_memory_copyout=False,fault_rollback_qualified=False,full_linux_acceptance='HOLD')

def campaign():
    roots={};states={};calls=[];uses=collections.Counter()
    def record(label,which,data,work,repeat,operation):
        index=len(roots)//2;names=[f'r{index:04d}:values',f'r{index:04d}:work']
        lengths=[len(data),len(work)]
        payloads=[data or b'\xa6',work or b'\x6a']
        for name,raw in zip(names,payloads,strict=True):
            roots[name]=dict(id=name,bytes=len(raw),initial_hex=raw.hex());states[name]=raw
        for step in range(repeat):
            before={name:states[name].hex() for name in names}
            logical_work=states[names[1]][:lengths[1]]
            code,unused,result=oracle.expected(which,data,logical_work)
            if operation=='snapshot-high' and lengths==[264,288] and (which&0xffffffff) in oracle.SELECTORS:
                staged=result[144:] if code==0 else logical_work[144:]
                result=logical_work[:144]+staged
                code=1<<32
            after_work=result if lengths[1] else states[names[1]]
            states[names[1]]=after_work
            calls.append(dict(index=len(calls),name=label+':'+str(step),operation=operation,
                roots=names,lengths=lengths,which=which,before=before,
                after={name:states[name].hex() for name in names},expected_return=code))
            uses.update(names)
    source=oracle.campaign()
    assert source['totals']['entries']==211
    for row in source['rows']:
        record(row['label'],row['which'],bytes.fromhex(row['values_hex']),
               bytes.fromhex(row['work_hex']),row['repeat'],'production')
    values=bytes.fromhex(source['rows'][0]['values_hex'])
    work=bytes(range(144))*2
    for index,which in enumerate((0,0xffffffff,1)):
        record('high-status:valid:'+str(which),which,values,work,1,'snapshot-high')
        record('high-status:upper:'+str(which),(0x76543210<<32)|which,values,work,1,'snapshot-high')
        invalid=bytearray(values);offset=oracle.SELECTORS[which];invalid[offset:offset+8]=bytes(8)
        record('high-status:bad-selected:'+str(which),which,bytes(invalid),work,1,'snapshot-high')
        record('high-status:no-provider:'+str(which),2+index,values,work,1,'snapshot-high')
    counts=dict(collections.Counter(row['operation'] for row in calls))
    assert len(calls)==TOTAL and counts==EXPECTED_COUNTS
    totals=dict(entries=len(calls),by_operation=counts,allocations=len(roots),root_uses=sum(uses.values()),
        reused_root_uses=sum(n-1 for n in uses.values()),journal_records=4*len(calls),entry_source_checks=2*len(calls),
        production_successes=sum(r['operation']=='production' and r['expected_return']==0 for r in calls),
        production_refusals=sum(r['operation']=='production' and r['expected_return']!=0 for r in calls))
    return dict(seed=oracle.SEED,roots=roots,calls=calls,final_payloads={name:raw.hex() for name,raw in states.items()},totals=totals)


def prepare(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    plan=campaign();binding=native.source_binding();inputs=native.save_inputs(output)
    write_json(output/'campaign.json',plan)
    result=dict(schema=SCHEMA,status='PREPARED',output=str(output),binding=binding,source_inputs=inputs,
        source_check=native.verify_inputs(output,inputs),python=identity(Path(sys.executable)),
        campaign=identity(output/'campaign.json'),totals=plan['totals'],subject_entry_calls=0,
        native_library_loaded=False,host_runtime_qualified=False,**scope())
    write_json(output/'report.json',result)
    return result

def initial_prefix(plan):
    return dict(schema='heptakernel.getrusage-values-counter-prefix.v1',status='RUNNING',phase='INITIAL',
        planned_entries=plan['totals']['entries'],attempts=0,returns=0,raw_records=0,verified=0,
        entry_source_checks=0,last_entry=None,attempts_by_operation=dict.fromkeys(OPS,0),verified_by_operation=dict.fromkeys(OPS,0))

def advance(prefix,phase,call):
    result=json.loads(json.dumps(prefix));index=call['index'];operation=call['operation']
    assert result['status']=='RUNNING'
    previous={'ATTEMPT':('INITIAL','VERIFIED'),'RETURN':('ATTEMPT',),'RAW':('RETURN',),'VERIFIED':('RAW',)}[phase]
    assert result['phase'] in previous
    if phase=='ATTEMPT':
        assert index==result['verified'];result['attempts']+=1;result['entry_source_checks']+=1
        result['attempts_by_operation'][operation]+=1
    else:
        assert result['last_entry']==index
        field={'RETURN':'returns','RAW':'raw_records','VERIFIED':'verified'}[phase];result[field]+=1
        if phase=='VERIFIED':result['verified_by_operation'][operation]+=1;result['entry_source_checks']+=1
    result.update(phase=phase,last_entry=index)
    return result

def validate_prefix(prefix,plan,complete=False):
    assert set(prefix)==set(initial_prefix(plan)) and prefix['planned_entries']==TOTAL
    for key in ('attempts','returns','raw_records','verified','entry_source_checks'):
        assert type(prefix[key]) is int and prefix[key]>=0
    a,r,w,v=(prefix[k] for k in ('attempts','returns','raw_records','verified'))
    assert 0<=v<=w<=r<=a<=TOTAL and a-v<=1
    assert prefix['entry_source_checks']==2*v+(a>v)
    assert sum(prefix['attempts_by_operation'].values())==a and sum(prefix['verified_by_operation'].values())==v
    assert set(prefix['attempts_by_operation'])==set(prefix['verified_by_operation'])==set(OPS)
    assert all(type(n) is int and 0<=n<=EXPECTED_COUNTS[op] for field in ('attempts_by_operation','verified_by_operation')
               for op,n in prefix[field].items())
    if complete:
        assert prefix['status']=='PASS' and prefix['phase']=='DONE' and a==r==w==v==TOTAL
        assert prefix['last_entry']==(TOTAL-1) and prefix['verified_by_operation']==EXPECTED_COUNTS
    return prefix

def load_library(path):
    path=Path(path).resolve();original=identity(path);parsed=native.elf(path.read_bytes())
    text=parsed['sections']['.text'];library=C.CDLL(str(path));function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_uint64,C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];function.restype=C.c_uint64
    address=C.cast(function,C.c_void_p).value;base=address-parsed['symbols'][native.EXPORT]['value']
    addresses={name:C.cast(getattr(library,name),C.c_void_p).value for name in native.EXPORTS}
    assert addresses=={name:base+parsed['symbols'][name]['value'] for name in native.EXPORTS}
    loaded=dict(library=original,load_base=base,function_address=address,all_export_addresses=addresses,
        text_address=base+text['address'],text_bytes=text['size'],text_sha256=sha(text['data']))
    check_loaded(loaded,text['data'])
    return library,function,loaded,text['data']

def check_loaded(record,text):
    assert identity(record['library']['path'])==record['library']
    assert len(text)==record['text_bytes'] and sha(text)==record['text_sha256']
    assert C.string_at(record['text_address'],len(text))==text
    return record['text_sha256']

def verify_loaded_record(record,built):
    assert record['library']==built['shared_library']
    parsed=native.elf(Path(record['library']['path']).read_bytes());text=parsed['sections']['.text']
    assert type(record['load_base']) is int and record['load_base']>0
    assert record['text_address']==record['load_base']+text['address']
    assert record['text_bytes']==text['size'] and record['text_sha256']==sha(text['data'])
    assert record['all_export_addresses']=={name:record['load_base']+parsed['symbols'][name]['value'] for name in native.EXPORTS}
    assert record['function_address']==record['all_export_addresses'][native.EXPORT]

def validate_observation(call,observed,allocations,source_check,loaded):
    assert set(observed)=={'index','name','operation','lengths','which','return_code','roots','source_check_before',
                           'loaded_text_sha256_before','function_address'}
    for key in ('index','name','operation','lengths','which'):assert observed[key]==call[key]
    assert type(observed['return_code']) is int and observed['return_code']==call['expected_return']
    assert observed['source_check_before']==source_check
    assert observed['loaded_text_sha256_before']==loaded['text_sha256']
    assert observed['function_address']==loaded['function_address']
    assert set(observed['roots'])==set(call['roots'])
    for name,length in zip(call['roots'],call['lengths'],strict=True):
        row=observed['roots'][name];assert set(row)=={'allocation','before_hex','after_hex'}
        assert row['allocation']==allocations[name] and 0<=length<=allocations[name]['bytes']
        assert row['before_hex']==envelope(name,bytes.fromhex(call['before'][name])).hex()
        assert row['after_hex']==envelope(name,bytes.fromhex(call['after'][name])).hex()

def verify_records(plan,allocations,observations,journal,prefix,source_check,loaded,final_roots):
    retained.validate_allocations(plan,allocations);validate_prefix(prefix,plan,True)
    assert len(observations)==TOTAL and len(journal)==(4*TOTAL)
    expected=initial_prefix(plan)
    for call,(observed,raw_sha) in zip(plan['calls'],observations,strict=True):
        validate_observation(call,observed,allocations,source_check,loaded[call['operation']])
        for offset,phase in enumerate(('ATTEMPT','RETURN','RAW','VERIFIED')):
            expected=advance(expected,phase,call)
            wanted=dict(entry=call['index'],operation=call['operation'],phase=phase,counters=expected)
            if phase in ('RAW','VERIFIED'):wanted['raw_record_sha256']=raw_sha
            if phase=='VERIFIED':wanted.update(source_check_after=source_check,loaded_text_sha256_after=loaded[call['operation']]['text_sha256'])
            assert journal[call['index']*4+offset][0]==wanted
    expected.update(status='PASS',phase='DONE');assert prefix==expected
    assert final_roots=={name:envelope(name,bytes.fromhex(raw)).hex() for name,raw in plan['final_payloads'].items()}
    return dict(plan['totals'],status='PASS',production_entries=211,controlled_entries=12,
        full_original_observations=True,four_phase_journal_equal=True,ordinary_disjoint_roots=True,
        full_current_and_saved_inputs=True,all_roots_retained_to_final_readback=True)

def output_files(output):
    root=Path(output)
    return {str(p.relative_to(root)):identity(p) for p in sorted(root.rglob('*')) if p.is_file() and p!=root/'report.json'}

def run(output,native_report):
    result=prepare(output);output=Path(result['output']);plan=json.loads((output/'campaign.json').read_bytes())
    result.update(status='STARTED',subject_entry_calls=None);write_json(output/'report.json',result)
    prefix=None
    try:
        original=Path(native_report).resolve();raw=original.read_bytes();production=native.verify(json.loads(raw))
        assert production['control'] is None and original.read_bytes()==raw
        (output/'native-report-production.original.json').write_bytes(raw)
        reports={'production':original};built={'production':production}
        result['native_reports']={'production':identity(original)}
        result['native_saved_reports']={'production':identity(output/'native-report-production.original.json')}
        for control in native.CONTROLS:
            directory=output/'controlled-native'/control
            candidate=native.build(directory,core_compiler=production['compilers']['core']['path'],
                disjoint_compiler_dir=Path(production['compilers']['disjoint']['path']).parent,control=control)
            path=directory/'report.json';built[control]=candidate;reports[control]=path
            saved=output/('native-report-'+control+'.original.json');saved.write_bytes(path.read_bytes())
            result['native_reports'][control]=identity(path);result['native_saved_reports'][control]=identity(saved)
            write_json(output/'report.json',result)
        libraries={op:load_library(row['shared_library']['path']) for op,row in built.items()}
        loaded={op:value[2] for op,value in libraries.items()};result.update(native_library_loaded=True,loaded=loaded)
        roots={name:Root(row) for name,row in plan['roots'].items()};allocations={name:root.metadata for name,root in roots.items()}
        ownership=retained.validate_allocations(plan,allocations)
        ownership.update(all_argument_ranges_inside_retained_allocations=True,logical_call_lengths_recorded_separately=True)
        result['ownership']=ownership;write_json(output/'allocations.json',allocations)
        prefix=initial_prefix(plan);write_json(output/'counters.json',prefix)
        (output/'observations.jsonl').write_bytes(b'');(output/'journal.jsonl').write_bytes(b'')
        def persist(phase,call,**extra):
            nonlocal prefix
            updated=advance(prefix,phase,call);validate_prefix(updated,plan)
            append_line(output/'journal.jsonl',dict(entry=call['index'],operation=call['operation'],phase=phase,counters=updated,**extra))
            write_json(output/'counters.json',updated);prefix=updated
        for call in plan['calls']:
            check=native.verify_inputs(output,result['source_inputs']);assert check==result['source_check']
            library,function,record,text=libraries[call['operation']];before_text=check_loaded(record,text)
            names=call['roots'];before={name:roots[name].full().hex() for name in names}
            assert before=={name:envelope(name,bytes.fromhex(call['before'][name])).hex() for name in names}
            arguments=[call['which']]
            for name,length in zip(names,call['lengths'],strict=True):
                assert 0<=length<=allocations[name]['bytes'];arguments.extend((roots[name].address,length))
            persist('ATTEMPT',call);code=function(*arguments);persist('RETURN',call)
            observed=dict(index=call['index'],name=call['name'],operation=call['operation'],lengths=call['lengths'],which=call['which'],return_code=code,
                roots={name:dict(allocation=allocations[name],before_hex=before[name],after_hex=roots[name].full().hex()) for name in names},
                source_check_before=check,loaded_text_sha256_before=before_text,function_address=record['function_address'])
            raw_sha=append_line(output/'observations.jsonl',observed);persist('RAW',call,raw_record_sha256=raw_sha)
            validate_observation(call,observed,allocations,result['source_check'],record)
            after=native.verify_inputs(output,result['source_inputs']);assert after==result['source_check']
            after_text=check_loaded(record,text)
            persist('VERIFIED',call,raw_record_sha256=raw_sha,source_check_after=after,loaded_text_sha256_after=after_text)
            if prefix['verified']%100==0:print(json.dumps(dict(verified=prefix['verified'],planned=TOTAL)),flush=True)
        final={name:root.full().hex() for name,root in roots.items()};write_json(output/'final-roots.json',final)
        prefix.update(status='PASS',phase='DONE');validate_prefix(prefix,plan,True);write_json(output/'counters.json',prefix)
        verified=verify_records(plan,allocations,read_lines(output/'observations.jsonl'),read_lines(output/'journal.jsonl'),
                                prefix,result['source_check'],loaded,final)
        for op,row in built.items():
            native.verify(row);assert identity(reports[op])==result['native_reports'][op]
            check_loaded(libraries[op][2],libraries[op][3])
        assert native.verify_inputs(output,result['source_inputs'])==result['source_check']
        result.update(status='PASS',subject_entry_calls=TOTAL,host_runtime_qualified=True,verification=verified,
            counters=identity(output/'counters.json'),all_roots_retained_to_final_readback=True)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),last_persisted_prefix=prefix,actual_total_known=False)
        raise
    finally:
        result['all_artifacts']=output_files(output);write_json(output/'report.json',result)
    return result

def verify_saved(report):
    report=Path(report).resolve();raw=report.read_bytes();original=identity(report);result=json.loads(raw)
    assert result['schema']==SCHEMA and result['status']=='PASS'
    output=Path(result['output']);assert report==output/'report.json'
    assert result['binding']==native.source_binding()
    assert result['source_check']==native.verify_inputs(output,result['source_inputs'])
    assert result['python']==identity(Path(sys.executable))
    assert result['campaign']==identity(output/'campaign.json')
    plan=json.loads((output/'campaign.json').read_bytes());assert plan==campaign()
    assert result['totals']==plan['totals'] and result['subject_entry_calls']==TOTAL
    assert set(result['native_reports'])==set(result['native_saved_reports'])==set(result['loaded'])==set(OPS)
    for op,row in result['native_reports'].items():
        path=Path(row['path']);saved=output/('native-report-'+op+'.original.json')
        assert identity(path)==row and identity(saved)==result['native_saved_reports'][op]
        assert path.read_bytes()==saved.read_bytes()
        built=native.verify(json.loads(saved.read_bytes()))
        assert built['control']==(None if op=='production' else op)
        verify_loaded_record(result['loaded'][op],built)
    counters=json.loads((output/'counters.json').read_bytes());assert result['counters']==identity(output/'counters.json')
    verified=verify_records(plan,json.loads((output/'allocations.json').read_bytes()),
        read_lines(output/'observations.jsonl'),read_lines(output/'journal.jsonl'),counters,result['source_check'],
        result['loaded'],json.loads((output/'final-roots.json').read_bytes()))
    assert result['verification']==verified
    assert result['host_runtime_qualified'] is result['native_library_loaded'] is result['all_roots_retained_to_final_readback'] is True
    assert result['all_artifacts']==output_files(output)
    for key,value in scope().items():assert result[key]==value
    assert identity(report)==original and report.read_bytes()==raw
    return result

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--verify-only',type=Path)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    assert sum((args.prepare_only,args.native_report is not None,args.verify_only is not None))==1
    if args.verify_only:
        assert args.output is None
        result=verify_saved(args.verify_only)
    else:
        assert args.output
        result=prepare(args.output) if args.prepare_only else run(args.output,args.native_report)
    print(json.dumps(dict(status=result['status'],mode='saved-readback' if args.verify_only else 'prepare' if args.prepare_only else 'native-host',
        subject_entry_calls=result['subject_entry_calls'],planned_entries=result['totals']['entries'],
        new_subject_entry_calls=0 if args.verify_only or args.prepare_only else result['subject_entry_calls'],
        by_operation=result['totals']['by_operation'],host_runtime_qualified=result['host_runtime_qualified'],
        actual_getrusage_calls=0,full_linux_acceptance='HOLD'),sort_keys=True))
