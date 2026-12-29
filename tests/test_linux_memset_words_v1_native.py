#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute HIA word fills against independent bytes and exact pinned Linux C."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import gzip
import json
import mmap
from pathlib import Path
import re
import shutil
import subprocess
import sys
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import hia_primitives_native as native
import linux_memset_words_v1_cases as catalog
import author_linux_memset_words_v1 as author
from hia_link_views_support import GuardedView
ROOT=native.ROOT
SOURCE,CONTRACT,EXPORTS=author.SOURCE,author.CONTRACT,author.EXPORTS
REFERENCE=ROOT/'tests/linux_reference/bitmap_replace_locked/lib/string.c'
REFERENCE_LOCK=ROOT/'compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json'
SCHEMA='heptakernel.linux-memset-words-v1-native.v1'

class Buffer:
    def __init__(self,payload,alignment=0):
        self.offset=32+alignment;self.initial=b'\xa5'*self.offset+payload+b'\x5a'*32
        self.storage=(C.c_ubyte*len(self.initial)).from_buffer_copy(self.initial)
        native.require(C.addressof(self.storage)%8==0,'Host allocation alignment')
        self.address=C.addressof(self.storage)+self.offset;self.length=len(payload)
    def complete(self):return bytes(self.storage)
    def expected(self,payload):return self.initial[:self.offset]+payload+self.initial[self.offset+self.length:]

def observation(index,case,result,complete,oracle):
    bits,payload,offset,value,count=case
    return dict(index=index,bits=bits,offset=offset,value=value,count=count,input_sha256=native.sha(payload),
                result=result,complete_root_hex=complete.hex(),oracle=oracle)

def expected_observation(index,case):
    bits,payload,offset,value,count=case;result,post=catalog.model(*case)
    complete=b'\xa5'*(32+index%8)+post+b'\x5a'*32
    oracle=None if result else dict(return_offset=offset,
        complete_root_hex=(b'\xa5'*(32+(-offset)%(bits//8))+post+b'\x5a'*32).hex())
    return observation(index,case,result,complete,oracle)

def oracle_source():
    raw=REFERENCE.read_bytes();lock=json.loads(REFERENCE_LOCK.read_bytes())
    row,=[r for r in lock['files'] if r['upstream_path']=='lib/string.c']
    native.require(len(raw)==row['bytes'] and native.sha(raw)==row['sha256'],'Pinned Linux source changed')
    definitions=[]
    for bits in (16,32,64):
        matches=re.findall(r'(?m)^void \*memset'+str(bits)+r'\([^\n]*\)\n\{[\s\S]*?^\}\n',raw.decode())
        native.require(len(matches)==1,'Missing exact Linux definition');definitions.append(matches[0])
    return ('#include <stddef.h>\n#include <stdint.h>\n'+
        ''.join(f'#define memset{bits} oracle_memset{bits}\n' for bits in (16,32,64))+'\n'.join(definitions)),lock['commit']

def linux_reference(output):
    text,commit=oracle_source();source,library=output/'linux-reference.c',output/'linux-reference.so'
    source.write_text(text);cc=shutil.which('cc');native.require(cc is not None,'C compiler required')
    argv=[cc,'-std=gnu11','-O2','-fno-builtin','-shared','-fPIC','-Wl,-Bsymbolic','-Wl,-z,noexecstack','-o',str(library),str(source)]
    process=subprocess.run(argv,capture_output=True,timeout=60)
    (output/'linux-reference.stdout').write_bytes(process.stdout);(output/'linux-reference.stderr').write_bytes(process.stderr)
    native.require(process.returncode==0 and not process.stderr,'Linux oracle compilation failed')
    loaded=C.CDLL(str(library))
    for bits,ctype in ((16,C.c_uint16),(32,C.c_uint32),(64,C.c_uint64)):
        fn=getattr(loaded,f'oracle_memset{bits}');fn.argtypes=[C.c_void_p,ctype,C.c_size_t];fn.restype=C.c_void_p
    return loaded,dict(source=native.identity(REFERENCE),lock=native.identity(REFERENCE_LOCK),
        extracted=native.identity(source),library=native.identity(library),compiler=native.identity(cc),
        argv=argv,exit_code=process.returncode,upstream_commit=commit)

def protected_worker(path):
    loaded=native.Loaded(json.loads(Path(path).read_bytes()));rows=[]
    for index,case in enumerate(catalog.protected_cases()):
        bits,payload,offset,value,count=case;result,post=catalog.model(*case);root=GuardedView(payload,guard_end=True)
        try:
            actual=loaded[f'native_linux_memset{bits}_v1'](root.address,root.length,offset,value,count)
            native.require(actual==result,'Protected return differs')
            rows.append(dict(index=index,bits=bits,offset=offset,value=value,count=count,result=actual,root=root.check(post)))
        finally:root.close()
    pointers=[]
    for bits,extent,offset,value,count,wanted in catalog.pointer_cases():
        actual=loaded[f'native_linux_memset{bits}_v1'](0,extent,offset,value,count)
        native.require(actual==wanted,'NULL-backed shape admission differs')
        pointers.append(dict(bits=bits,extent=extent,offset=offset,value=value,count=count,result=actual))
    loaded.check();print(json.dumps(dict(status='PASS',rows=rows,pointers=pointers,loaded_text_unchanged=True),separators=(',',':')))

def expected_mapping(payload,post):
    size=((len(payload)+64+mmap.PAGESIZE-1)//mmap.PAGESIZE)*mmap.PAGESIZE
    before=b'\xa5'*(size-len(payload))+payload;after=b'\xa5'*(size-len(post))+post
    return dict(logical_bytes=len(payload),mapped_bytes=size,readonly_mapping=False,
        initial_complete_mapping_sha256=native.sha(before),observed_complete_mapping_sha256=native.sha(after),
        expected_complete_mapping_sha256=native.sha(after),complete_mapping_matches=True,payload_hex=post.hex(),
        canaries_unchanged=True,exact_logical_end_has_prot_none_page=True)

def verify_protected(process):
    native.require(type(process['exit_code']) is int and process['exit_code']==0,'Protected process failed')
    for key in ('stdout','stderr'):native.require(native.identity(process[key]['path'])==process[key],'Protected data changed')
    native.require(Path(process['stderr']['path']).read_bytes()==b'','Protected diagnostics')
    result=json.loads(Path(process['stdout']['path']).read_bytes());expected=[]
    for index,case in enumerate(catalog.protected_cases()):
        bits,payload,offset,value,count=case;status,post=catalog.model(*case)
        expected.append(dict(index=index,bits=bits,offset=offset,value=value,count=count,result=status,root=expected_mapping(payload,post)))
    pointers=[dict(bits=b,extent=e,offset=o,value=v,count=c,result=r) for b,e,o,v,c,r in catalog.pointer_cases()]
    native.require(result==dict(status='PASS',rows=expected,pointers=pointers,loaded_text_unchanged=True),'Protected observations differ')
    return len(expected)+len(pointers)

def controls(output,args):
    results=[];original=SOURCE.read_text()
    for name,before,after,bits,payload,offset,value,count in catalog.CONTROLS:
        native.require(before in original and original.replace(before,after,1)!=original,'Control mutation not applicable')
        directory=output/name;directory.mkdir();source=directory/'subject.hepta';source.write_text(original.replace(before,after,1))
        built=native.build(directory/'build',source,EXPORTS,args.core_compiler,args.disjoint_compiler_dir)
        loaded=native.Loaded(built);root=Buffer(payload)
        actual=loaded[f'native_linux_memset{bits}_v1'](root.address,root.length,offset,value,count)
        expected,post=catalog.model(bits,payload,offset,value,count);observed=root.complete()
        wrong_result,wrong_post=catalog.control_model(name,bits,payload,offset,value,count)
        native.require(actual==wrong_result and observed==root.expected(wrong_post),'Incorrect implementation counterexample differs')
        native.require(actual!=expected or observed!=root.expected(post),'Incorrect implementation not detected')
        loaded.check()
        results.append(dict(name=name,bits=bits,build_report=native.identity(directory/'build/report.json'),
            expected_result=expected,actual_result=actual,expected_complete_root_hex=root.expected(post).hex(),
            actual_complete_root_hex=observed.hex(),detected=True,native_calls=1))
    return results

def verify_report(report):
    native.require(report['schema']==SCHEMA and report['status']=='PASS','Incomplete campaign')
    native.require(report['guest_executions']==0 and report['default_runtime_integrated'] is False and
                   report['full_linux_acceptance']=='HOLD','Changed qualification scope')
    for key in ('runner','cases','author','contract','build_report','journal','protected_process'):
        native.require(native.identity(report[key]['path'])==report[key],'Changed input/artifact: '+key)
    native.require(report['runner']==native.identity(__file__) and report['cases']==native.identity(catalog.__file__) and
        report['author']==native.identity(author.__file__) and report['contract']==native.identity(CONTRACT),'Wrong executing sources')
    native.require(SOURCE.read_text()==author.source() and json.loads(CONTRACT.read_bytes())==author.contract(),'Author/contract differs')
    native.require(report['all_roots_and_guards_compared'] is True and report['loaded_text_unchanged'] is True,'Incomplete observations')
    built=json.loads(Path(report['build_report']['path']).read_bytes())
    native.require(built['source']==native.identity(SOURCE) and built['exports']==EXPORTS,'Wrong HIA subject');native.verify_build(built)
    counts,oracle_count=Counter(),0
    with gzip.open(report['journal']['path'],'rt') as stream:
        for index,case in enumerate(catalog.cases()):
            row=json.loads(next(stream));native.require(row==expected_observation(index,case),'Saved full observation differs')
            counts[str(case[0])]+=1;oracle_count+=row['result']==0
        native.require(stream.read()=='','Trailing observations')
    native.require(report['native_calls_by_width']==dict(counts) and report['native_calls']==sum(counts.values()) and
                   report['linux_oracle_calls']==oracle_count,'Changed native/oracle totals')
    oracle=report['linux_reference'];text,commit=oracle_source()
    native.require(oracle['source']==native.identity(REFERENCE) and oracle['lock']==native.identity(REFERENCE_LOCK) and
        oracle['upstream_commit']==commit and Path(oracle['extracted']['path']).read_text()==text,'Wrong Linux oracle')
    for key in ('source','lock','extracted','library','compiler'):
        native.require(native.identity(oracle[key]['path'])==oracle[key],'Changed oracle artifact')
    native.require(type(oracle['exit_code']) is int and oracle['exit_code']==0,'Oracle process failed')
    protected=verify_protected(json.loads(Path(report['protected_process']['path']).read_bytes()))
    native.require(report['protected_calls']==protected,'Changed protected total')
    native.require(len(report['controls'])==len(catalog.CONTROLS),'Missing compiled controls')
    for plan,row in zip(catalog.CONTROLS,report['controls']):
        name,before,after,bits,payload,offset,value,count=plan
        native.require(native.identity(row['build_report']['path'])==row['build_report'],'Changed control build')
        controlled=json.loads(Path(row['build_report']['path']).read_bytes());native.verify_build(controlled)
        native.require(Path(controlled['source']['path']).read_text()==SOURCE.read_text().replace(before,after,1),'Wrong control source')
        expected,post=catalog.model(bits,payload,offset,value,count);complete=b'\xa5'*32+post+b'\x5a'*32
        observed=bytes.fromhex(row['actual_complete_root_hex']);wrong_result,wrong_post=catalog.control_model(name,bits,payload,offset,value,count)
        native.require(row['name']==name and row['bits']==bits and row['expected_result']==expected and
            row['expected_complete_root_hex']==complete.hex() and type(row['actual_result']) is int and
            row['actual_result']==wrong_result and observed==b'\xa5'*32+wrong_post+b'\x5a'*32 and
            (row['actual_result']!=expected or observed!=complete) and row['detected'] is True and row['native_calls']==1,
            'Changed compiled control observations')
    return dict(status='PASS',saved_observations=sum(counts.values()),linux_oracle_observations=oracle_count,
        protected_observations=protected,compiled_incorrect_observations=len(catalog.CONTROLS),
        new_subject_calls=0,new_subject_compiles=0,new_library_loads=0)

def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),runner=native.identity(__file__),
        cases=native.identity(catalog.__file__),author=native.identity(author.__file__),contract=native.identity(CONTRACT),
        guest_executions=0,default_runtime_integrated=False,full_linux_acceptance='HOLD')
    try:
        native.require(SOURCE.read_text()==author.source() and json.loads(CONTRACT.read_bytes())==author.contract(),'Author agreement failed')
        built=native.build(output/'build',SOURCE,EXPORTS,args.core_compiler,args.disjoint_compiler_dir)
        report['build_report']=native.identity(output/'build/report.json');loaded=native.Loaded(built)
        oracle,report['linux_reference']=linux_reference(output)
        counts,oracle_count=Counter(),0;journal=output/'observations.jsonl.gz'
        with gzip.open(journal,'xt') as stream:
            for index,case in enumerate(catalog.cases()):
                bits,payload,offset,value,count=case;expected,post=catalog.model(*case);root=Buffer(payload,index%8)
                actual=loaded[f'native_linux_memset{bits}_v1'](root.address,root.length,offset,value,count)
                native.require(actual==expected and root.complete()==root.expected(post),f'Native case differs: {index}')
                oracle_observation=None
                if expected==0:
                    aligned=Buffer(payload,(-offset)%(bits//8))
                    pointer=getattr(oracle,f'oracle_memset{bits}')(aligned.address+offset,value,count)
                    native.require(pointer==aligned.address+offset and aligned.complete()==aligned.expected(post),'Exact Linux result differs')
                    oracle_observation=dict(return_offset=pointer-aligned.address,complete_root_hex=aligned.complete().hex());oracle_count+=1
                stream.write(json.dumps(observation(index,case,actual,root.complete(),oracle_observation),separators=(',',':'))+'\n')
                counts[str(bits)]+=1
        loaded.check()
        argv=[sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--protected-worker',str(output/'build/report.json')]
        process=subprocess.run(argv,capture_output=True,timeout=180)
        (output/'protected.stdout').write_bytes(process.stdout);(output/'protected.stderr').write_bytes(process.stderr)
        receipt=dict(argv=argv,exit_code=process.returncode,stdout=native.identity(output/'protected.stdout'),stderr=native.identity(output/'protected.stderr'))
        native.save(output/'protected-process.json',receipt);protected=verify_protected(receipt);report['controls']=controls(output,args)
        report.update(status='PASS',native_calls=sum(counts.values()),native_calls_by_width=dict(counts),linux_oracle_calls=oracle_count,
            protected_calls=protected,journal=native.identity(journal),protected_process=native.identity(output/'protected-process.json'),
            all_roots_and_guards_compared=True,loaded_text_unchanged=True)
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:native.save(output/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_calls','linux_oracle_calls','protected_calls')}))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('core-compiler','disjoint-compiler-dir','output','verify-only','protected-worker'):parser.add_argument('--'+key,type=Path)
    args=parser.parse_args()
    if args.protected_worker:return protected_worker(args.protected_worker)
    if args.verify_only:print(json.dumps(verify_report(json.loads(args.verify_only.read_bytes()))));return
    if not all((args.output,args.core_compiler,args.disjoint_compiler_dir)):parser.error('Run requires output and compilers')
    campaign(args)

if __name__=='__main__':main()
