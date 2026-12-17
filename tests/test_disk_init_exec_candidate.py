#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native private pathname/candidate campaign with an explicit normal-host copy double.

--prepare-only runs the independent oracle and emits no native qualification.
The native path executes the real caller, user planner, ownership, path and FD objects; the
production privileged transfer object is verified but never loaded on the host.
"""
from __future__ import annotations
import argparse,ast,collections,ctypes as C,gzip,hashlib,json,os,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Exec-candidate tests require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_candidate_reference as reference
FIXTURE=ROOT/'tests/fixtures/disk_init_exec_vectors_copy_double.c'
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def write_json(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def durable_json(path,value):
    path=Path(path);temporary=path.with_name(path.name+'.pending')
    with temporary.open('w') as stream:
        stream.write(json.dumps(value,indent=2,sort_keys=True)+'\n');flush_evidence(stream)
    temporary.replace(path)
def flush_evidence(stream):
    stream.flush();os.fsync(stream.fileno())

class Guarded:
    def __init__(self,payload,seed):
        self.payload=bytes(payload);self.left=reference.pattern(64,seed);self.right=reference.pattern(64,seed+13)
        self.storage=C.create_string_buffer(self.left+self.payload+self.right,128+len(self.payload))
        self.address=C.addressof(self.storage)+64
    def snapshot(self):return self.storage.raw
    def check(self,value):
        assert len(value)==128+len(self.payload)
        assert value[:64]==self.left and value[-64:]==self.right
        return value[64:-64]

def guarded_record(buffer,raw,retain):
    return dict(complete=retain(raw),payload=retain(raw[64:-64]),
        left_guard_hex=raw[:64].hex(),right_guard_hex=raw[-64:].hex(),
        expected_left_guard_hex=buffer.left.hex(),expected_right_guard_hex=buffer.right.hex())

def snapshot_trace(lib):
    rows=[];errors=[];calls=None
    try:
        calls=int(lib.exec_vectors_double_calls())
        if not 0<=calls<=8192:errors.append('copy-double count outside retained capacity')
        for index in range(min(max(calls,0),8192)):
            row=dict(index=index)
            try:
                for field,name in enumerate(('address','count','result')):
                    row[name]=int(lib.exec_vectors_double_field(index,field))
                pointer=lib.exec_vectors_double_plan(index)
                row['plan']=C.string_at(pointer,192) if pointer else b''
                if not pointer:errors.append('missing plan pointer at '+str(index))
            except BaseException as error:
                row['capture_error']=repr(error);errors.append(repr(error))
            rows.append(row)
    except BaseException as error:errors.append(repr(error))
    return dict(calls=calls,rows=rows,errors=errors,complete=not errors)

def invoke_observed(entry,args,*,name,lengths,buffers,pages,read_trace,retain,counts,report,
                    journal,stream,save,observation_dir,expected_record=None,counter_prefix='native_entry'):
    # This helper never validates returned bytes. Every assertion about them is
    # made by its caller only after the complete observation has been flushed.
    before=[guarded_record(b,b.snapshot(),retain) for b in buffers]
    pages_before={str(address):guarded_record(b,b.snapshot(),retain) for address,b in pages.items()}
    attempted=counter_prefix+'_attempts';returned=counter_prefix+'_calls'
    counts[attempted]+=1
    attempt=dict(name=name,ordinal=counts[attempted],lengths=list(lengths),state='about-to-call',returned=False,
        guarded_roots_before=before,guarded_user_pages_before=pages_before)
    report['last_attempt']=attempt;report[attempted]=counts[attempted]
    journal.write(json.dumps(attempt,sort_keys=True)+'\n');flush_evidence(journal);save()
    actual=entry(*args)
    # Publish the completed-return count before attempting any post-call read.
    counts[returned]+=1;report[returned]=counts[returned]
    signed=actual-(1<<64) if actual>>63 else actual
    return_counts=report.setdefault('return_counts',{})
    return_counts[str(signed)]=return_counts.get(str(signed),0)+1
    report['last_attempt']=dict(attempt,state='returned',returned=True,status=actual)
    report['last_observation']=dict(name=name,state='snapshot-pending',returned_status=actual)
    save()
    root_snapshots=[b.snapshot() for b in buffers]
    page_snapshots={address:b.snapshot() for address,b in pages.items()}
    try:trace_capture=read_trace()
    except BaseException as error:trace_capture=dict(calls=None,rows=[],errors=[repr(error)],complete=False)
    after=[guarded_record(b,raw,retain) for b,raw in zip(buffers,root_snapshots)]
    pages_after={str(address):guarded_record(pages[address],raw,retain) for address,raw in page_snapshots.items()}
    plan_bytes=bytearray();trace=[];plans=[]
    for row in trace_capture['rows']:
        plan=bytes(row.get('plan',b''));plans.append(plan)
        trace.append({**{k:v for k,v in row.items() if k!='plan'},'plan_offset':len(plan_bytes),'plan_bytes':len(plan)})
        plan_bytes.extend(plan)
    calls=trace_capture['calls']
    if calls is not None:counts['copy_double_calls']+=calls
    record=dict(name=name,ordinal=counts[attempted],status=actual,output_consumable=actual==0,
        roots_before=[row['payload'] for row in before],roots_after=[row['payload'] for row in after],
        guarded_roots_before=before,guarded_roots_after=after,
        guarded_user_pages_before=pages_before,guarded_user_pages_after=pages_after,
        observed_copy_calls=calls,trace=trace,raw_plans=retain(bytes(plan_bytes)),
        trace_capture_errors=trace_capture['errors'],trace_capture_complete=trace_capture['complete'],
        semantic_validation_completed=False,**(expected_record or {}))
    observation_dir=Path(observation_dir);observation_dir.mkdir(exist_ok=True)
    path=observation_dir/(str(counts[attempted]).zfill(6)+'.json');durable_json(path,record)
    stream.write(json.dumps(record,sort_keys=True)+'\n');flush_evidence(stream)
    report['last_observation']=dict(name=name,state='persisted-before-validation',record=identity(path),
        trace_capture_complete=trace_capture['complete'])
    save()
    return dict(status=actual,root_snapshots=root_snapshots,page_snapshots=page_snapshots,
        trace_capture=trace_capture,plans=plans,record=record)

def check_plans(intervals,owners,observation):
    captured=observation['trace_capture']
    assert captured['complete'] and not captured['errors'],captured['errors']
    assert captured['calls']==len(captured['rows'])==len(observation['plans'])
    trace=[]
    for index,(row,plan) in enumerate(zip(captured['rows'],observation['plans'])):
        actual={k:row[k] for k in ('address','count','result')}
        expected=intervals.model(intervals.request(actual['address'],actual['count'],0),owners,bytes(192))
        assert len(plan)==192 and expected['status']==0 and expected['output']==plan and expected['prefix']==actual['count'],('copy plan',index)
        trace.append(actual)
    return trace

def prepare(output,cases):
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    rows=[]
    with gzip.open(output/'prepared-cases.jsonl.gz','wt',encoding='utf-8') as stream:
        for index,case in enumerate(cases):
            before=reference.initial_work(case,17+index)
            expected=reference.expected(case['request'],case['pages'],before,
                lengths=case.get('lengths'),override=case.get('override'))
            assert expected['signed_status']==case['wanted'],case['name']
            if 'before_prefix' in case:
                assert expected['status']!=0 and expected['output']==before[:reference.PREFIX_BYTES]
                assert expected['output'][:8]==reference.words(reference.R_MAGIC)
            row=dict(name=case['name'],input_hex=case['request'].hex(),
                pages={str(k):v.hex() for k,v in case['pages'].items()},before_hex=before.hex(),
                expected_output_hex=expected['output'].hex(),expected_status=expected['status'],
                output_consumable=expected['status']==0,path_bytes=expected.get('path_bytes'),
                candidate_inode=expected.get('candidate_inode'),image_input_sha256=expected.get('image_input_sha256'),
                previous_ready_output='before_prefix' in case,
                expected_reads=expected['trace'],lengths=case.get('lengths'),override=case.get('override'),
                anonymous_pages=case.get('anon_pages',0),anonymous_protection=case.get('anon_prot',3))
            stream.write(json.dumps(row,sort_keys=True)+'\n')
            rows.append(dict(name=case['name'],signed_status=expected['signed_status'],
                complete_output_sha256=sha(expected['output']),admitted_copy_calls=len(expected['trace'])))
    report=dict(schema='heptakernel.disk-init-exec-candidate-prepared.v1',status='PREPARED',
        cases=len(rows),names=[x['name'] for x in rows],status_counts=dict(collections.Counter(str(x['signed_status']) for x in rows)),
        oracle=identity(Path(reference.__file__)),test=identity(__file__),prepared=identity(output/'prepared-cases.jsonl.gz'),
        original_fd_and_user_memory_model_binding=reference.model_binding(),
        output_consumption_requires_current_return_zero=True,
        stale_ready_receipt_refusal_cases=sum('before_prefix' in case for case in cases),
        native_entry_attempts=0,native_entry_calls=0,privileged_host_executions=0,guest_executions=0,runtime_qualified=False,
        ordinary_component_qualified=False,live_exec_transaction_qualified=False,full_linux_acceptance='HOLD')
    write_json(output/'report.json',report);return report

def bind_real_texts(native,objects,library):
    final=native.elf(Path(library).read_bytes());text=final['sections']['.text'];rows={}
    for role in ('caller','usercopy_plan','ownership','path','fd_plan','fd_close'):
        original=native.elf(Path(objects[role]['path']).read_bytes());part=original['sections']['.text']
        assert identity(objects[role]['path'])==objects[role]
        exports={n:s for n,s in original['symbols'].items() if s['info']==18 and s['section']==part['index']}
        expected_names={native.EXPORT} if role=='caller' else set(native.PROVIDER_EXPORTS[role])
        assert set(exports)==expected_names
        bases={final['symbols'][n]['value']-row['value'] for n,row in exports.items()};assert len(bases)==1
        base=bases.pop();wanted=bytearray(part['data']);targets=[]
        reloc=original['sections'].get('.rela.text',dict(data=b''))['data']
        for off,info,addend in struct.iter_unpack('<QQq',reloc):
            target=native.relocation_support.undefined_target(original,info)
            assert info&0xffffffff==4 and addend==-4 and 1<=off<=len(wanted)-4
            assert wanted[off-1]==0xe8 and wanted[off:off+4]==bytes(4)
            allowed=set(native.IMPORTS) if role=='caller' else {'native_disk_init_anon_ownership'} if role=='usercopy_plan' else {'fd_exec_close'} if role=='fd_plan' else set()
            assert target in allowed;targets.append(target)
            struct.pack_into('<i',wanted,off,final['symbols'][target]['value']-4-base-off)
        at=base-text['address'];assert at>=0 and text['data'][at:at+len(wanted)]==wanted
        for name,row in exports.items():
            actual=final['symbols'][name]
            assert (actual['info'],actual['other'],actual['size'],actual['section'])==(row['info'],row['other'],row['size'],text['index'])
        rows[role]=dict(object=objects[role],bytes=len(wanted),linked_text_sha256=sha(wanted),targets=targets)
    assert sum(len(row['targets']) for row in rows.values())==6
    assert final['sections']['.hia.uabi']['data']==native.elf(Path(objects['caller']['path']).read_bytes())['sections']['.hia.uabi']['data']
    ordinary=b''.join(native.elf(Path(objects[role]['path']).read_bytes())['sections']['.hia.abi']['data'] for role in ('usercopy_plan','ownership','path','fd_plan','fd_close'))
    assert final['sections']['.hia.abi']['data']==ordinary
    return rows

def link_host(native,built,output):
    output.mkdir();tools={name:identity(Path(shutil.which(name)).resolve()) for name in ('gcc','ld')}
    obj=output/'copy-double.o';library=output/'host.so'
    commands=[('compile',[tools['gcc']['path'],'-O2','-fPIC','-fno-stack-protector','-fno-builtin','-c',str(FIXTURE),'-o',str(obj)])]
    for label,argv in commands:
        p=subprocess.run(argv,capture_output=True,timeout=60)
        (output/(label+'.stdout')).write_bytes(p.stdout);(output/(label+'.stderr')).write_bytes(p.stderr)
        assert p.returncode==0,(label,p.returncode,p.stderr)
    objects={role:built['objects'][role] for role in ('caller','usercopy_plan','ownership','path','fd_plan','fd_close')}
    paths=[objects[role]['path'] for role in ('caller','usercopy_plan','ownership','path','fd_plan','fd_close')]+[str(obj)]
    hashes=[sha(Path(path).read_bytes()) for path in paths]
    with native.sealed_objects(paths,hashes) as sealed:
        argv=[tools['ld']['path'],'-shared','-Bsymbolic','--no-undefined','--build-id=none','-z','noexecstack',
            '-e',native.EXPORT,'-o',str(library),*map(str,sealed['paths'])]
        p=subprocess.run(argv,capture_output=True,pass_fds=sealed['descriptors'],timeout=60)
        (output/'link.stdout').write_bytes(p.stdout);(output/'link.stderr').write_bytes(p.stderr)
        assert p.returncode==0,(p.returncode,p.stderr);native.verify_originals(paths,sealed['payloads'])
    return dict(library=identity(library),objects=objects,fixture=identity(FIXTURE),fixture_object=identity(obj),tools=tools,
        full_original_text_binding=bind_real_texts(native,objects,library),production_privileged_object_loaded=False)

def run(native_report,output,*,limit=None):
    import disk_init_exec_candidate_build_support as native
    import test_disk_init_usercopy_plan as intervals
    built=json.loads(Path(native_report).read_bytes());native.verify(built)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-exec-candidate-host.v1',status='FAIL',native_report=identity(native_report),
        native_entry_attempts=0,native_entry_calls=0,privileged_host_executions=0,guest_executions=0,runtime_qualified=False,
        live_exec_transaction_qualified=False,actual_user_page_permission_or_fault_recovery_qualified=False,
        private_candidate_only=True,live_fd_or_image_or_page_table_writes=False,
        explicit_copy_double=True,development_filtered=limit is not None,campaign_complete=False,full_linux_acceptance='HOLD')
    counts=collections.Counter();saved=[];blobs=output/'roots'
    def save():
        report.update(native_entry_attempts=counts['native_entry_attempts'],native_entry_calls=counts['native_entry_calls'],
            counts=dict(counts),case_names=list(saved),validated_cases=len(saved))
        durable_json(output/'report.json',report)
    try:
        paths=set(native.source_paths())|{Path(__file__).resolve(),Path(reference.__file__).resolve(),FIXTURE}
        sources={str(path.relative_to(ROOT)):identity(path) for path in paths}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        tools=dict(python=identity(Path(sys.executable).resolve()))
        linked=link_host(native,built,output/'host-link');library=Path(linked['library']['path'])
        parsed=native.elf(library.read_bytes());lib=C.CDLL(str(library));entry=getattr(lib,native.EXPORT)
        entry.argtypes=[C.c_void_p,C.c_uint64]*3;entry.restype=C.c_uint64
        lib.exec_vectors_double_reset.argtypes=[C.c_uint64,C.c_uint64];lib.exec_vectors_double_reset.restype=None
        lib.exec_vectors_double_page.argtypes=[C.c_uint64,C.c_void_p];lib.exec_vectors_double_page.restype=C.c_int
        lib.exec_vectors_double_calls.argtypes=[];lib.exec_vectors_double_calls.restype=C.c_uint64
        lib.exec_vectors_double_plan.argtypes=[C.c_uint64];lib.exec_vectors_double_plan.restype=C.c_void_p
        lib.exec_vectors_double_field.argtypes=[C.c_uint64,C.c_uint64];lib.exec_vectors_double_field.restype=C.c_uint64
        base=C.cast(entry,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
        def loaded_text():
            section=parsed['sections']['.text'];actual=C.string_at(base+section['address'],section['size'])
            assert actual==section['data'] and identity(library)==linked['library']
            assert bind_real_texts(native,linked['objects'],library)==linked['full_original_text_binding']
            return dict(bytes=len(actual),sha256=sha(actual))
        loaded=loaded_text();cases=reference.cases();cases=cases if limit is None else cases[:limit]
        report.update(source_inputs=sources,tools=tools,host_link=linked,loaded_text=loaded);save()
        blobs.mkdir()
        def retain(raw):
            digest=sha(raw);path=blobs/(digest+'.bin')
            if not path.exists():
                with path.open('wb') as stream:stream.write(raw);flush_evidence(stream)
            assert path.read_bytes()==raw;return identity(path)
        with (output/'attempts.jsonl').open('w') as journal,gzip.open(output/'observations.jsonl.gz','wt',encoding='utf-8') as stream:
            for ordinal,case in enumerate(cases):
                owners=intervals.fixture(fragmented=True,seed=ordinal)
                if case.get('anon_pages'):
                    anonymous_bytes=case['anon_pages']*intervals.PAGE
                    owners=intervals.transition(owners,intervals.policy.admit(length=anonymous_bytes))
                    if case['anon_prot']!=3:
                        owners=intervals.transition(owners,intervals.policy.admit(
                            10,intervals.ANON,anonymous_bytes,prot=case['anon_prot']))
                assert intervals.owner_model(owners) is not None
                before=reference.initial_work(case,ordinal+17)
                wanted=reference.expected(case['request'],case['pages'],before,lengths=case.get('lengths'),override=case.get('override'))
                assert wanted['signed_status']==case['wanted']
                buffers=[Guarded(case['request'],ordinal+1),Guarded(owners,ordinal+2),Guarded(before,ordinal+3)]
                pages={address:Guarded(value,ordinal+index+30) for index,(address,value) in enumerate(sorted(case['pages'].items()))}
                fault=case.get('override',(0,0));lib.exec_vectors_double_reset(*fault)
                for address,buffer in pages.items():assert lib.exec_vectors_double_page(address,buffer.address)==1
                lengths=case.get('lengths',(9280,65600,61216))
                observation=invoke_observed(entry,
                    [word for buffer,length in zip(buffers,lengths,strict=True) for word in (buffer.address,length)],
                    name=case['name'],lengths=lengths,buffers=buffers,pages=pages,
                    read_trace=lambda:snapshot_trace(lib),retain=retain,counts=counts,report=report,
                    journal=journal,stream=stream,save=save,observation_dir=output/'case-observations',
                    expected_record=dict(expected_trace=wanted['trace'],expected_output_sha256=sha(wanted['output'])))
                actual=observation['status'];record=observation['record']
                observed=[b.check(raw) for b,raw in zip(buffers,observation['root_snapshots'],strict=True)]
                observed_pages={address:pages[address].check(raw) for address,raw in observation['page_snapshots'].items()}
                trace=check_plans(intervals,owners,observation)
                assert actual==wanted['status'],(case['name'],actual,wanted['status'])
                assert observed[0]==case['request'] and observed[1]==owners
                assert observed[2][:13552]==wanted['output'],(case['name'],'complete private candidate capsule')
                assert trace==wanted['trace'],(case['name'],'actual terminal read sequence')
                if wanted['signed_status'] in (-22,-38) and not wanted['trace']:assert observed[2]==before
                for address,raw in observed_pages.items():assert raw==case['pages'][address]
                if actual:assert observed[2][:13552]==before[:13552];counts['complete_output_refusals']+=1
                else:
                    capsule=observed[2][:13552]
                    assert capsule[:8]==reference.words(reference.R_MAGIC)
                    assert capsule[128:288]==case['request'][:160] and capsule[288:384]==case['request'][160:256]
                    assert capsule[4528:13552]==case['request'][256:9280]
                    assert sha(capsule[4480:13552])==wanted['image_input_sha256']
                    path_bytes=wanted['path_bytes']
                    assert 1<=path_bytes<=4096 and capsule[384+path_bytes-1]==0
                    assert capsule[384+path_bytes:4480]==bytes(4096-path_bytes)
                    counts['complete_candidate_capsules']+=1
                if 'before_prefix' in case:
                    assert actual!=0 and observed[2][:13552]==case['before_prefix']
                    assert observed[2][:8]==reference.words(reference.R_MAGIC)
                    assert not record['output_consumable'];counts['stale_ready_receipt_refusals']+=1
                counts['readonly_root_bytes_compared']+=9280+len(owners);counts['output_bytes_compared']+=13552
                counts['user_bytes_compared']+=len(pages)*4096;counts['guard_bytes_compared']+=(3+len(pages))*128
                saved.append(case['name']);report['last_observation']['semantic_validation_completed']=True;save()
        assert loaded_text()==loaded
        for name,row in sources.items():assert identity(ROOT/name)==row and sha((output/'inputs'/name).read_bytes())==row['sha256']
        for row in {**tools,**linked['tools']}.values():assert identity(row['path'])==row
        native.verify(built);assert identity(native_report)==report['native_report']
        report.update(status='PASS',native_entry_calls=counts['native_entry_calls'],counts=dict(counts),case_names=saved,
            campaign_complete=limit is None,complete_output_and_readonly_roots_compared=True,
            complete_capsule_bytes=13552,image_plan_input_bytes=9072,output_consumption_requires_current_return_zero=True,
            zero_user_writes=True,all_admitted_copy_plans_independently_compared=True,
            all_sources_tools_original_objects_and_loaded_text_reread=True,
            observations=identity(output/'observations.jsonl.gz'),attempts=identity(output/'attempts.jsonl'),retained_binary_files=len(list(blobs.iterdir())))
    except BaseException as error:report['error']=repr(error);raise
    finally:
        for key,name in (('observations','observations.jsonl.gz'),('attempts','attempts.jsonl')):
            path=output/name
            if path.is_file():report[key]=identity(path)
        if blobs.is_dir():report['retained_binary_files']=len(list(blobs.iterdir()))
        save()
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--prepare-only',action='store_true');p.add_argument('--native-report',type=Path)
    p.add_argument('--limit',type=int,help='Development subset; never a full campaign qualification')
    a=p.parse_args()
    if a.prepare_only:
        assert a.native_report is None and a.limit is None
        result=prepare(a.output,reference.cases())
    else:
        assert a.native_report is not None and (a.limit is None or a.limit>0)
        result=run(a.native_report,a.output,limit=a.limit)
    print(json.dumps(dict(status=result['status'],native_entry_calls=result['native_entry_calls'],report=str(a.output/'report.json'))))
if __name__=='__main__':main()
