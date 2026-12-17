#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded native exec-vector campaign with an explicit normal-host copy double.

--prepare-only runs the independent oracle and emits no native qualification.
The native path executes the real caller, planner and ownership object; the
production privileged transfer object is verified but never loaded on the host.
"""
from __future__ import annotations
import argparse,ast,collections,ctypes as C,gzip,hashlib,json,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Exec-vector tests require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_vectors_reference as reference
FIXTURE=ROOT/'tests/fixtures/disk_init_exec_vectors_copy_double.c'
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def write_json(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')

class Guarded:
    def __init__(self,payload,seed):
        self.payload=bytes(payload);self.left=reference.pattern(64,seed);self.right=reference.pattern(64,seed+13)
        self.storage=C.create_string_buffer(self.left+self.payload+self.right,128+len(self.payload))
        self.address=C.addressof(self.storage)+64
    def read(self):
        value=self.storage.raw;assert value[:64]==self.left and value[-64:]==self.right
        return value[64:-64]

def prepare(output,cases):
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    rows=[]
    with gzip.open(output/'prepared-cases.jsonl.gz','wt',encoding='utf-8') as stream:
        for index,case in enumerate(cases):
            before=reference.initial_work(case,17+index)
            expected=reference.expected(case['request'],case['pages'],before,
                lengths=case.get('lengths'),override=case.get('override'))
            assert expected['signed_status']==case['wanted'],case['name']
            if 'wanted_rsp' in case:assert expected['rsp']==case['wanted_rsp'],case['name']
            if 'before_prefix' in case:
                assert expected['status']!=0 and expected['output']==before[:reference.PREFIX_BYTES]
                assert expected['output'][reference.PAGE:reference.PAGE+8]==reference.words(reference.R_MAGIC)
            row=dict(name=case['name'],request_hex=case['request'].hex(),
                pages={str(k):v.hex() for k,v in case['pages'].items()},before_hex=before.hex(),
                expected_output_hex=expected['output'].hex(),expected_status=expected['status'],
                output_consumable=expected['status']==0,expected_rsp=expected.get('rsp'),wanted_rsp=case.get('wanted_rsp'),
                previous_ready_output='before_prefix' in case,
                expected_reads=expected['trace'],lengths=case.get('lengths'),override=case.get('override'),
                anonymous_pages=case.get('anon_pages',0),anonymous_protection=case.get('anon_prot',3))
            stream.write(json.dumps(row,sort_keys=True)+'\n')
            rows.append(dict(name=case['name'],signed_status=expected['signed_status'],
                complete_output_sha256=sha(expected['output']),admitted_copy_calls=len(expected['trace'])))
    report=dict(schema='heptakernel.disk-init-exec-vectors-prepared.v1',status='PREPARED',
        cases=len(rows),names=[x['name'] for x in rows],status_counts=dict(collections.Counter(str(x['signed_status']) for x in rows)),
        oracle=identity(Path(reference.__file__)),test=identity(__file__),prepared=identity(output/'prepared-cases.jsonl.gz'),
        minimum_rsp_headroom_bytes=reference.INITIAL_RSP_HEADROOM,output_consumption_requires_current_return_zero=True,
        stale_ready_receipt_refusal_cases=sum('before_prefix' in case for case in cases),
        native_entry_calls=0,privileged_host_executions=0,guest_executions=0,runtime_qualified=False,
        ordinary_component_qualified=False,full_linux_acceptance='HOLD')
    write_json(output/'report.json',report);return report

def bind_real_texts(native,objects,library):
    final=native.elf(Path(library).read_bytes());text=final['sections']['.text'];rows={}
    for role in ('caller','usercopy_plan','ownership'):
        original=native.elf(Path(objects[role]['path']).read_bytes());part=original['sections']['.text']
        assert identity(objects[role]['path'])==objects[role]
        exports={n:s for n,s in original['symbols'].items() if s['info']==18 and s['section']==part['index']}
        expected_names={native.EXPORT} if role=='caller' else set(native.PROVIDER_EXPORTS[role])
        assert set(exports)==expected_names
        bases={final['symbols'][n]['value']-row['value'] for n,row in exports.items()};assert len(bases)==1
        base=bases.pop();wanted=bytearray(part['data']);targets=[]
        reloc=original['sections'].get('.rela.text',dict(data=b''))['data']
        for off,info,addend in struct.iter_unpack('<QQq',reloc):
            target=original['records'][info>>32]['name']
            assert info&0xffffffff==4 and addend==-4 and wanted[off-1]==0xe8 and wanted[off:off+4]==bytes(4)
            allowed=set(native.IMPORTS) if role=='caller' else {'native_disk_init_anon_ownership'} if role=='usercopy_plan' else set()
            assert target in allowed;targets.append(target)
            struct.pack_into('<i',wanted,off,final['symbols'][target]['value']-4-base-off)
        at=base-text['address'];assert at>=0 and text['data'][at:at+len(wanted)]==wanted
        for name,row in exports.items():
            actual=final['symbols'][name]
            assert (actual['info'],actual['other'],actual['size'],actual['section'])==(row['info'],row['other'],row['size'],text['index'])
        rows[role]=dict(object=objects[role],bytes=len(wanted),linked_text_sha256=sha(wanted),targets=targets)
    assert sum(len(row['targets']) for row in rows.values())==3
    assert final['sections']['.hia.uabi']['data']==native.elf(Path(objects['caller']['path']).read_bytes())['sections']['.hia.uabi']['data']
    ordinary=b''.join(native.elf(Path(objects[role]['path']).read_bytes())['sections']['.hia.abi']['data'] for role in ('usercopy_plan','ownership'))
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
    objects={role:built['objects'][role] for role in ('caller','usercopy_plan','ownership')}
    paths=[objects[role]['path'] for role in ('caller','usercopy_plan','ownership')]+[str(obj)]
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
    import disk_init_exec_vectors_build_support as native
    import test_disk_init_usercopy_plan as intervals
    built=json.loads(Path(native_report).read_bytes());native.verify(built)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-exec-vectors-host.v1',status='FAIL',native_report=identity(native_report),
        native_entry_calls=0,privileged_host_executions=0,guest_executions=0,runtime_qualified=False,
        live_exec_transaction_qualified=False,actual_user_page_permission_or_fault_recovery_qualified=False,
        explicit_copy_double=True,development_filtered=limit is not None,full_linux_acceptance='HOLD')
    def save():write_json(output/'report.json',report)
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
        counts=collections.Counter();returns=collections.Counter();saved=[];blobs=output/'roots';blobs.mkdir()
        def retain(raw):
            digest=sha(raw);path=blobs/(digest+'.bin')
            if not path.exists():path.write_bytes(raw)
            assert path.read_bytes()==raw;return identity(path)
        with (output/'attempts.jsonl').open('w') as journal,gzip.open(output/'observations.jsonl.gz','wt',encoding='utf-8') as stream:
            for ordinal,case in enumerate(cases):
                owners=intervals.fixture(fragmented=True,seed=ordinal)
                if case.get('anon_pages'):
                    owners=intervals.transition(owners,intervals.policy.admit(length=case['anon_pages']*4096,prot=case['anon_prot']))
                assert intervals.owner_model(owners) is not None
                before=reference.initial_work(case,ordinal+17)
                wanted=reference.expected(case['request'],case['pages'],before,lengths=case.get('lengths'),override=case.get('override'))
                assert wanted['signed_status']==case['wanted']
                if 'wanted_rsp' in case:assert wanted['rsp']==case['wanted_rsp']
                buffers=[Guarded(case['request'],ordinal+1),Guarded(owners,ordinal+2),Guarded(before,ordinal+3)]
                pages={address:Guarded(value,ordinal+index+30) for index,(address,value) in enumerate(sorted(case['pages'].items()))}
                fault=case.get('override',(0,0));lib.exec_vectors_double_reset(*fault)
                for address,buffer in pages.items():assert lib.exec_vectors_double_page(address,buffer.address)==1
                lengths=case.get('lengths',(96,65600,20864))
                retained_before=[retain(b.payload) for b in buffers]
                journal.write(json.dumps(dict(name=case['name'],lengths=lengths,roots=retained_before,started=True))+'\n');journal.flush()
                actual=entry(*[word for buffer,length in zip(buffers,lengths,strict=True) for word in (buffer.address,length)])
                observed=[b.read() for b in buffers];retained_after=[retain(raw) for raw in observed]
                observed_calls=lib.exec_vectors_double_calls();trace=[]
                for i in range(observed_calls):
                    plan=C.string_at(lib.exec_vectors_double_plan(i),192)
                    record=dict(address=lib.exec_vectors_double_field(i,0),count=lib.exec_vectors_double_field(i,1),result=lib.exec_vectors_double_field(i,2))
                    expected_plan=intervals.model(intervals.request(record['address'],record['count'],0),owners,bytes(192))
                    assert expected_plan['status']==0 and expected_plan['output']==plan and expected_plan['prefix']==record['count']
                    trace.append(record)
                record=dict(name=case['name'],status=actual,output_consumable=actual==0,roots_before=retained_before,roots_after=retained_after,
                    trace=trace,expected_trace=wanted['trace'],expected_output_sha256=sha(wanted['output']))
                stream.write(json.dumps(record,sort_keys=True)+'\n');stream.flush()
                assert actual==wanted['status'],(case['name'],actual,wanted['status'])
                assert observed[0]==case['request'] and observed[1]==owners
                assert observed[2][:4160]==wanted['output'],(case['name'],'full output page and receipt')
                assert trace==wanted['trace'],(case['name'],'actual terminal read sequence')
                if wanted['signed_status']==-22 and not wanted['trace']:assert observed[2]==before
                for address,page in pages.items():assert page.read()==case['pages'][address]
                if actual:assert observed[2][:4160]==before[:4160];counts['complete_output_refusals']+=1
                else:
                    rsp=struct.unpack_from('<Q',observed[2],4120)[0]
                    assert rsp>=reference.STACK+reference.INITIAL_RSP_HEADROOM and rsp%16==0
                    assert observed[2][:reference.INITIAL_RSP_HEADROOM]==bytes(reference.INITIAL_RSP_HEADROOM)
                    counts['successful_stacks_with_headroom']+=1
                if 'before_prefix' in case:
                    assert actual!=0 and observed[2][:4160]==case['before_prefix']
                    assert observed[2][4096:4104]==reference.words(reference.R_MAGIC)
                    assert not record['output_consumable'];counts['stale_ready_receipt_refusals']+=1
                counts['native_entry_calls']+=1;counts['copy_double_calls']+=observed_calls
                counts['readonly_root_bytes_compared']+=96+len(owners);counts['output_bytes_compared']+=4160
                counts['user_bytes_compared']+=len(pages)*4096;counts['guard_bytes_compared']+=(3+len(pages))*128
                returns[str(wanted['signed_status'])]+=1;saved.append(case['name'])
        assert loaded_text()==loaded
        for name,row in sources.items():assert identity(ROOT/name)==row and sha((output/'inputs'/name).read_bytes())==row['sha256']
        for row in {**tools,**linked['tools']}.values():assert identity(row['path'])==row
        native.verify(built);assert identity(native_report)==report['native_report']
        report.update(status='PASS',native_entry_calls=counts['native_entry_calls'],counts=dict(counts),return_counts=dict(returns),case_names=saved,
            campaign_complete=limit is None,complete_output_and_readonly_roots_compared=True,
            minimum_rsp_headroom_bytes=reference.INITIAL_RSP_HEADROOM,output_consumption_requires_current_return_zero=True,
            zero_user_writes=True,all_admitted_copy_plans_independently_compared=True,
            all_sources_tools_original_objects_and_loaded_text_reread=True,
            observations=identity(output/'observations.jsonl.gz'),attempts=identity(output/'attempts.jsonl'),retained_root_files=len(list(blobs.iterdir())))
    except BaseException as error:report['error']=repr(error);raise
    finally:save()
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
