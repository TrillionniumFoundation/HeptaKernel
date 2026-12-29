#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute native HIA string copies against exact Linux bodies and independent bytes."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import gzip
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import hia_primitives_native as native
import linux_string_copy_v1_cases as catalog
from hia_link_views_support import GuardedView
import author_linux_string_copy_v1 as author
ROOT=native.ROOT
SOURCE=ROOT/'src/linux_string_copy_v1.hepta'
CONTRACT=ROOT/'compatibility/native-linux-string-copy-v1-abi.json'
REFERENCE=ROOT/'tests/linux_reference/bitmap_replace_locked/lib/string.c'
REFERENCE_LOCK=ROOT/'compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json'
SCHEMA='heptakernel.linux-string-copy-v1-native.v1'
EXPORTS={'native_linux_'+n+'_v1':dict(parameters=[6,7]+([1] if n=='strncat' else []),effects=14) for n in catalog.NAMES}

class Buffer:
    def __init__(self,payload,alignment=0):
        self.offset=32+alignment;self.length=len(payload)
        self.initial=b'\xa5'*self.offset+payload+b'\x5a'*32
        self.storage=(C.c_ubyte*len(self.initial)).from_buffer_copy(self.initial)
        self.address=C.addressof(self.storage)+self.offset
    def complete(self):return bytes(self.storage)
    def expected(self,payload):return self.initial[:self.offset]+payload+self.initial[self.offset+self.length:]

def arguments(name,roots,count):
    return [item for root in roots for item in (root.address,root.length)]+([count] if name=='strncat' else [])

def observation(index,name,source,destination,count,value,roots,oracle=None):
    return dict(index=index,name=name,count=count,result=value,source_sha256=native.sha(source),
        destination_sha256=native.sha(destination),complete_roots_hex=[r.complete().hex() for r in roots],oracle=oracle)

def expected_observation(index,name,source,destination,count):
    value,after=catalog.model(name,source,destination,count)
    roots=[Buffer(source,index%8),Buffer(destination,(index+3)%8)]
    complete=[roots[0].expected(source).hex(),roots[1].expected(after).hex()]
    oracle=dict(result=value,complete_roots_hex=complete) if value!=catalog.INVALID else None
    row=observation(index,name,source,destination,count,value,roots,oracle);row['complete_roots_hex']=complete
    return row

def reference_source():
    raw=REFERENCE.read_bytes();lock=json.loads(REFERENCE_LOCK.read_bytes())
    row,=[item for item in lock['files'] if item['upstream_path']=='lib/string.c']
    native.require(len(raw)==row['bytes'] and native.sha(raw)==row['sha256'],'Pinned Linux source changed')
    definitions=[]
    for name in catalog.NAMES:
        matches=re.findall(r'(?m)^char \*'+name+r'\([^\n]*\)\n\{[\s\S]*?^\}\n',raw.decode())
        native.require(len(matches)==1,'Missing exact Linux definition '+name);definitions.append(matches[0])
    return '#include <stddef.h>\n'+''.join('#define '+n+' oracle_'+n+'\n' for n in catalog.NAMES)+'\n'.join(definitions)

def linux_reference(output):
    source,library=output/'linux-reference.c',output/'linux-reference.so';source.write_text(reference_source())
    cc=shutil.which('cc');native.require(cc is not None,'C compiler required')
    argv=[cc,'-std=gnu11','-O2','-fno-builtin','-shared','-fPIC','-Wl,-Bsymbolic','-Wl,-z,noexecstack','-o',str(library),str(source)]
    result=subprocess.run(argv,capture_output=True,timeout=60)
    (output/'linux-reference.stdout').write_bytes(result.stdout);(output/'linux-reference.stderr').write_bytes(result.stderr)
    native.require(result.returncode==0 and not result.stderr,'Linux C oracle compile failed')
    loaded=C.CDLL(str(library))
    for name in catalog.NAMES:
        fn=getattr(loaded,'oracle_'+name);fn.argtypes=[C.c_void_p,C.c_void_p]+([C.c_size_t] if name=='strncat' else []);fn.restype=C.c_void_p
    return loaded,dict(source=native.identity(REFERENCE),lock=native.identity(REFERENCE_LOCK),extracted=native.identity(source),
        library=native.identity(library),compiler=native.identity(cc),argv=argv,exit_code=result.returncode,
        upstream_commit=json.loads(REFERENCE_LOCK.read_bytes())['commit'],definitions=list(catalog.NAMES))

def protected_worker(path):
    loaded=native.Loaded(json.loads(Path(path).read_bytes()));observations=[]
    for index,(name,source,destination,count) in enumerate(catalog.protected_cases()):
        roots=[GuardedView(source,readonly=True,guard_end=True),GuardedView(destination,guard_end=True)]
        try:
            expected,after=catalog.model(name,source,destination,count)
            result=loaded['native_linux_'+name+'_v1'](*arguments(name,roots,count))
            native.require(result==expected,'Protected return differs')
            observations.append(dict(index=index,name=name,count=count,result=result,roots=[roots[0].check(source),roots[1].check(after)]))
        finally:
            for root in roots:root.close()
    pointers=[]
    for name,sl,dl,count,expected in catalog.pointer_cases():
        result=loaded['native_linux_'+name+'_v1'](0,sl,0,dl,*([count] if name=='strncat' else []))
        native.require(result==expected,'Inaccessible-pointer shape admission differs')
        pointers.append(dict(name=name,source_length=sl,destination_length=dl,count=count,result=result))
    loaded.check();print(json.dumps(dict(status='PASS',observations=observations,pointer_refusals=pointers)))

def verify_protected(process):
    native.require(type(process['exit_code']) is int and process['exit_code']==0,'Protected worker failed')
    for key in ('stdout','stderr'):native.require(native.identity(process[key]['path'])==process[key],'Protected stream changed')
    native.require(Path(process['stderr']['path']).read_bytes()==b'','Protected worker diagnostics')
    observed=json.loads(Path(process['stdout']['path']).read_bytes());native.require(observed['status']=='PASS','Incomplete protected observations')
    cases=list(catalog.protected_cases());native.require(len(cases)==len(observed['observations']),'Protected count differs')
    for index,((name,source,destination,count),row) in enumerate(zip(cases,observed['observations'])):
        expected,after=catalog.model(name,source,destination,count)
        native.require({k:row[k] for k in ('index','name','count','result')}==dict(index=index,name=name,count=count,result=expected),'Protected result differs')
        native.require(len(row['roots'])==2,'Missing protected root')
        for role,(initial,payload,root) in enumerate(zip((source,destination),(source,after),row['roots'])):
            size=((len(initial)+64+4095)//4096)*4096;before=b'\xa5'*(size-len(initial))+initial
            complete=before[:size-len(initial)]+payload
            wanted=dict(logical_bytes=len(payload),mapped_bytes=size,readonly_mapping=(role==0),initial_complete_mapping_sha256=native.sha(before),
                observed_complete_mapping_sha256=native.sha(complete),expected_complete_mapping_sha256=native.sha(complete),complete_mapping_matches=True,
                payload_hex=payload.hex(),canaries_unchanged=True,exact_logical_end_has_prot_none_page=True)
            native.require(root==wanted,'Protected complete mapping differs')
    pointers=[dict(name=n,source_length=s,destination_length=d,count=c,result=r) for n,s,d,c,r in catalog.pointer_cases()]
    native.require(observed['pointer_refusals']==pointers,'Pointer admission catalog differs')
    return len(cases)+len(pointers)

def mutations():
    return (
      ('stpcpy-return-start','  b11_return_end:bool = compare.eq(b11_mode,b11_end_mode)',
       '  b11_return_end:bool = compare.ne(b11_mode,b11_end_mode)','stpcpy',b'abc\0',b'\xa9'*8,None),
      ('missing-nul','  b11_terminator:u8 = const() {"value":0}',
       '  b11_terminator:u8 = const() {"value":91}','strcpy',b'abc\0',b'\xa9'*8,None),
      ('overwrite-prefix','  b2_append_mode:u64 = const() {"value":2}',
       '  b2_append_mode:u64 = const() {"value":4}','strcat',b'bc\0',b'a\0'+b'\xa9'*6,None),
      ('truncate-u64-count','  b1_result:u64 = call(b1_source,b1_destination,b1_count,b1_mode) {"function":"copy_string"}',
       '  b1_narrow:u32 = int.cast(b1_count) {"mode":"wrap"}\n  b1_truncated:u64 = int.cast(b1_narrow) {"mode":"wrap"}\n  b1_result:u64 = call(b1_source,b1_destination,b1_truncated,b1_mode) {"function":"copy_string"}',
       'strncat',b'abc\0',b'q\0'+b'\xa9'*7,(1<<32)+1))

def compiled_controls(output,args):
    original=SOURCE.read_text();controls=[]
    for name,old,new,entry,source,destination,count in mutations():
        native.require(original.count(old)==1,'Mutation site differs')
        path=output/(name+'.hepta');path.write_text(original.replace(old,new))
        built=native.build(output/name,path,EXPORTS,args.core_compiler,args.disjoint_compiler_dir)
        loaded=native.Loaded(built);roots=[Buffer(source),Buffer(destination)]
        expected,after=catalog.model(entry,source,destination,count)
        result=loaded['native_linux_'+entry+'_v1'](*arguments(entry,roots,count))
        wrong_result,wrong_after=catalog.control_model(name,entry,source,destination,count)
        native.require(result==wrong_result and roots[1].complete()==roots[1].expected(wrong_after),'Control differs from exact incorrect byte model')
        native.require((result!=expected or roots[1].complete()!=roots[1].expected(after)) and roots[0].complete()==roots[0].expected(source),'Incorrect implementation escaped')
        loaded.check()
        controls.append(dict(name=name,build_report=native.identity(output/name/'report.json'),entry=entry,source_hex=source.hex(),
            destination_hex=destination.hex(),count=count,expected_result=expected,actual_result=result,actual_complete_source_hex=roots[0].complete().hex(),
            actual_complete_destination_hex=roots[1].complete().hex(),detected=True,subject_calls=1))
    return controls

def input_paths():return [Path(__file__).resolve(),Path(catalog.__file__).resolve(),Path(author.__file__).resolve(),SOURCE,CONTRACT]

def verify_report(report):
    native.require(report['schema']==SCHEMA and report['status']=='PASS','Incomplete string-copy qualification')
    native.require(report['guest_executions']==0 and report['default_runtime_integrated'] is False and report['full_linux_acceptance']=='HOLD','Scope changed')
    author.check();native.require(report['source_inputs']=={str(p.relative_to(ROOT)):native.identity(p) for p in input_paths()},'Source binding differs')
    for key in ('journal','build_report','protected_process'):native.require(native.identity(report[key]['path'])==report[key],'Changed '+key)
    native.require(report['all_native_roots_and_guards_compared'] is True and report['all_loaded_text_unchanged'] is True,'Incomplete root/code observations')
    built=json.loads(Path(report['build_report']['path']).read_bytes())
    native.require(built['exports']==EXPORTS and built['source']==native.identity(SOURCE),'Wrong subject');native.verify_build(built)
    counts,oracle_count=Counter(),0
    with gzip.open(report['journal']['path'],'rt') as stream:
        for index,(name,source,destination,count) in enumerate(catalog.cases()):
            row=json.loads(next(stream));native.require(row==expected_observation(index,name,source,destination,count),'Saved complete observation differs')
            counts[name]+=1;oracle_count+=row['oracle'] is not None
        native.require(stream.read()=='','Trailing journal data')
    native.require(report['native_calls_by_function']==dict(counts) and type(report['native_calls']) is int and
        report['native_calls']==sum(counts.values()) and report['linux_oracle_calls']==oracle_count,'Native/oracle counts differ')
    reference=report['linux_reference']
    native.require(reference['source']==native.identity(REFERENCE) and reference['lock']==native.identity(REFERENCE_LOCK) and
        reference['definitions']==list(catalog.NAMES) and reference['upstream_commit']==json.loads(REFERENCE_LOCK.read_bytes())['commit'],'Wrong Linux reference')
    for key in ('source','lock','extracted','library','compiler'):native.require(native.identity(reference[key]['path'])==reference[key],'Reference file changed')
    native.require(Path(reference['extracted']['path']).read_text()==reference_source() and type(reference['exit_code']) is int and reference['exit_code']==0,'Wrong C source/process')
    protected=verify_protected(json.loads(Path(report['protected_process']['path']).read_bytes()))
    native.require(report['protected_calls']==protected,'Protected count differs')
    native.require([x['name'] for x in report['controls']]==[x[0] for x in mutations()],'Control set differs')
    for item,(name,old,new,entry,source,destination,count) in zip(report['controls'],mutations()):
        row=item['build_report'];native.require(native.identity(row['path'])==row,'Control build changed')
        controlled=json.loads(Path(row['path']).read_bytes());native.verify_build(controlled)
        native.require(Path(controlled['source']['path']).read_text()==SOURCE.read_text().replace(old,new),'Wrong incorrect source')
        expected,after=catalog.model(entry,source,destination,count);roots=[Buffer(source),Buffer(destination)]
        wrong_result,wrong_after=catalog.control_model(name,entry,source,destination,count)
        native.require(item['detected'] is True and item['subject_calls']==1 and item['entry']==entry and item['source_hex']==source.hex() and
            item['destination_hex']==destination.hex() and item['count']==count and item['expected_result']==expected and
            type(item['actual_result']) is int and item['actual_result']==wrong_result and
            item['actual_complete_source_hex']==roots[0].expected(source).hex() and item['actual_complete_destination_hex']==roots[1].expected(wrong_after).hex() and
            (item['actual_result']!=expected or item['actual_complete_destination_hex']!=roots[1].expected(after).hex()),'Changed or undetected control')
    native.require(report['compiled_incorrect_calls']==len(mutations()),'Control count differs')
    return dict(status='PASS',saved_observations=sum(counts.values()),linux_oracle_observations=oracle_count,protected_observations=protected,
        compiled_incorrect_observations=len(mutations()),new_subject_calls=0,new_subject_compiles=0,new_library_loads=0)

def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),guest_executions=0,default_runtime_integrated=False,full_linux_acceptance='HOLD',
        source_inputs={str(p.relative_to(ROOT)):native.identity(p) for p in input_paths()})
    try:
        for p in input_paths():
            target=output/'inputs'/p.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(p.read_bytes())
        author.check();native.require(json.loads(CONTRACT.read_bytes())['exports']==EXPORTS,'ABI mismatch')
        built=native.build(output/'build',SOURCE,EXPORTS,args.core_compiler,args.disjoint_compiler_dir)
        report['build_report']=native.identity(output/'build/report.json');loaded=native.Loaded(built)
        reference,report['linux_reference']=linux_reference(output);counts,oracle_count=Counter(),0;journal=output/'observations.jsonl.gz'
        with gzip.open(journal,'xt') as stream:
            for index,(name,source,destination,count) in enumerate(catalog.cases()):
                roots=[Buffer(source,index%8),Buffer(destination,(index+3)%8)]
                expected,after=catalog.model(name,source,destination,count)
                result=loaded['native_linux_'+name+'_v1'](*arguments(name,roots,count))
                native.require(result==expected and roots[0].complete()==roots[0].expected(source) and roots[1].complete()==roots[1].expected(after),f'Native case differs: {index} {name}')
                oracle=None
                if expected!=catalog.INVALID:
                    reference_roots=[Buffer(source,index%8),Buffer(destination,(index+3)%8)]
                    pointer=getattr(reference,'oracle_'+name)(reference_roots[1].address,reference_roots[0].address,*([count] if name=='strncat' else []))
                    value=pointer-reference_roots[1].address
                    native.require(value==expected and reference_roots[0].complete()==reference_roots[0].expected(source) and
                        reference_roots[1].complete()==reference_roots[1].expected(after),'Pinned Linux differs')
                    oracle=dict(result=value,complete_roots_hex=[r.complete().hex() for r in reference_roots]);oracle_count+=1
                stream.write(json.dumps(observation(index,name,source,destination,count,result,roots,oracle),separators=(',',':'))+'\n');counts[name]+=1
        loaded.check();native.verify_build(built)
        argv=[sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--protected-worker',str(output/'build/report.json')]
        process=subprocess.run(argv,capture_output=True,timeout=180)
        (output/'protected.stdout').write_bytes(process.stdout);(output/'protected.stderr').write_bytes(process.stderr)
        saved=dict(argv=argv,exit_code=process.returncode,stdout=native.identity(output/'protected.stdout'),stderr=native.identity(output/'protected.stderr'))
        native.save(output/'protected-process.json',saved);report['protected_calls']=verify_protected(saved)
        report['controls']=compiled_controls(output,args)
        report.update(status='PASS',native_calls=sum(counts.values()),native_calls_by_function=dict(counts),linux_oracle_calls=oracle_count,
            compiled_incorrect_calls=len(mutations()),protected_process=native.identity(output/'protected-process.json'),journal=native.identity(journal),
            all_native_roots_and_guards_compared=True,all_loaded_text_unchanged=True)
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:native.save(output/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_calls','linux_oracle_calls','protected_calls','compiled_incorrect_calls')}))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output','verify-only','protected-worker'):parser.add_argument('--'+name,type=Path)
    args=parser.parse_args()
    if args.protected_worker:return protected_worker(args.protected_worker)
    if args.verify_only:print(json.dumps(verify_report(json.loads(args.verify_only.read_bytes()))));return
    if not all((args.output,args.core_compiler,args.disjoint_compiler_dir)):parser.error('Run requires output and both compiler paths')
    campaign(args)
if __name__=='__main__':main()
