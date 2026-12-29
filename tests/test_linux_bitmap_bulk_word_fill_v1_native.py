#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the two-object bitmap graph, frozen owner and pinned Linux C bodies."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import gzip
import json
import mmap
from pathlib import Path
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_linux_bitmap_bulk_word_fill_v1 as author
import linux_bitmap_bulk_word_fill_v1_build as graph
import linux_bitmap_bulk_word_fill_v1_cases as catalog
from hia_link_views_support import GuardedView
native=graph.native
need,identity,sha,save=native.require,native.identity,native.sha,native.save
SCHEMA='heptakernel.linux-bitmap-bulk-word-fill-v1-native.v1'
LINUX_LOCK=ROOT/'compatibility/native-linux-bitmap-bulk-v1-linux-source-lock.json'


def exact(left,right):
    return json.dumps(left,sort_keys=True,separators=(',',':'))==json.dumps(right,sort_keys=True,separators=(',',':'))


class Buffer:
    def __init__(self,payload,alignment):
        self.prefix=32+alignment;self.length=len(payload)
        self.initial=b'\xa5'*self.prefix+bytes(payload)+b'\x5a'*32
        self.storage=(C.c_ubyte*len(self.initial)).from_buffer_copy(self.initial)
        need(C.addressof(self.storage)%8==0,'Host buffer base alignment')
        self.address=C.addressof(self.storage)+self.prefix
    def complete(self):return bytes(self.storage)
    def expected(self,payload):return self.initial[:self.prefix]+bytes(payload)+self.initial[self.prefix+self.length:]


def source_paths():
    paths=set(graph.dependency_paths())|catalog.legacy.author_data_paths(ROOT,component='bitmap_bulk')
    paths.update((Path(__file__).resolve(),Path(catalog.__file__).resolve(),Path(catalog.legacy.__file__).resolve(),
                  Path(catalog.legacy.source_cases.__file__).resolve(),Path(catalog.legacy.source_reference.__file__).resolve(),
                  author.SOURCE,author.ABI,LINUX_LOCK))
    return sorted(paths)


def source_binding():
    need(author.SOURCE.read_bytes()==author.compose() and author.ABI.read_bytes()==author.encoded(author.contract()),
         'Candidate author or ABI differs')
    return {str(p.relative_to(ROOT)):identity(p) for p in source_paths()}


def wire_case(case):
    return dict(label=case['label'],entry=case['entry'],raw_nbits=case['args'][-1],
                input_roots_hex=[bytes(x).hex() for x in case['args'][:-1]])


def expected_roots(buffers,alignment):
    return [(b'\xa5'*(32+alignment)+bytes(payload)+b'\x5a'*32).hex() for payload in buffers]


def expected_observation(index,case,alignment):
    status,buffers=catalog.model(case['entry'],case['args'])
    ordinary=dict(result=status,complete_roots_hex=expected_roots(buffers,alignment))
    linux=None if status else dict(result=0,complete_roots_hex=expected_roots(buffers,0))
    return dict(index=index,alignment=alignment,case=wire_case(case),candidate=ordinary,original_owner=ordinary,linux=linux)


def call_native(loaded,case,alignment):
    status,expected=catalog.model(case['entry'],case['args'])
    roots=[Buffer(payload,alignment) for payload in case['args'][:-1]]
    args=[value for root in roots for value in (root.address,root.length)]+[case['args'][-1]]
    actual=loaded[case['entry']](*args)
    complete=[root.complete() for root in roots]
    need(actual==status and complete==[root.expected(payload) for root,payload in zip(roots,expected)],
         'Native graph/owner differs: '+case['label'])
    return dict(result=actual,complete_roots_hex=[data.hex() for data in complete])


def oracle_source():
    lock=json.loads(LINUX_LOCK.read_bytes());files={row['upstream_path']:row for row in lock['files']}
    texts=[]
    for definition in lock['definitions']:
        row=files[definition['upstream_path']];raw=(ROOT/row['local_path']).read_bytes()
        need(len(raw)==row['bytes'] and sha(raw)==row['sha256'],'Pinned Linux file differs')
        selected=b''.join(raw.splitlines(keepends=True)[definition['first_line']-1:])[:definition['bytes']]
        need(selected.decode()==definition['text'] and sha(selected)==definition['sha256'],'Pinned Linux definition differs')
        texts.append(selected.decode())
    need(len(texts)==10,'Linux definition inventory changed')
    prefix=('#include <stddef.h>\n#include <stdint.h>\n'
            '#ifdef __always_inline\n#undef __always_inline\n#endif\n'
            '#define __always_inline inline __attribute__((__always_inline__))\n'
            '#define memset pinned_linux_memset\n#define memcpy pinned_linux_memcpy\n')
    source=prefix+'\n'.join(texts[8:10])+'\n'+'\n'.join(texts[i] for i in (0,4,5,6,7))+'\n'
    for width in (32,64):
        source+=f'#define BITS_PER_LONG {width}\n'
        source+=f'_Static_assert(sizeof(uint{width}_t)*8 == {width}, "numeric word profile");\n'
        for operation in ('zero','fill','copy'):
            source+=f'#define bitmap_{operation} pinned_bitmap_{operation}{width}\n'
        # Only the unsigned-long signature type is specialized. Function bodies
        # and all size/constant predicates remain exact locked Linux text.
        source+='\n'.join(text.replace('unsigned long',f'uint{width}_t') for text in texts[1:4])+'\n'
        for operation in ('zero','fill','copy'):
            name=f'oracle_bitmap_{operation}{width}'
            if operation=='copy':
                source+=f'uint64_t {name}(const void *source, void *destination, uint32_t count) {{ bitmap_copy(destination,source,count); return 0; }}\n'
            else:
                source+=f'uint64_t {name}(void *destination, uint32_t count) {{ bitmap_{operation}(destination,count); return 0; }}\n'
        source+='#undef BITS_PER_LONG\n'
        source+=''.join(f'#undef bitmap_{op}\n' for op in ('zero','fill','copy'))
    source+='_Static_assert(sizeof(unsigned int)==4, "Linux nbits unsigned int");\n'
    return source,lock['commit']


def build_oracle(output):
    output.mkdir();source=output/'linux.c';library=output/'linux.so';text,commit=oracle_source();source.write_text(text)
    compiler=shutil.which('cc');need(compiler is not None,'C compiler required')
    argv=[compiler,'-std=gnu11','-O2','-fno-builtin','-fno-tree-loop-distribute-patterns','-Wno-overflow',
          '-shared','-fPIC','-Wl,-Bsymbolic','-Wl,-z,noexecstack','-o',str(library),str(source)]
    result=subprocess.run(argv,capture_output=True,timeout=60)
    (output/'stdout').write_bytes(result.stdout);(output/'stderr').write_bytes(result.stderr)
    need(result.returncode==0 and result.stderr==b'','Pinned Linux oracle compilation failed')
    loaded=C.CDLL(str(library))
    for name in author.EXPORTS:
        op=name.removeprefix('native_linux_').removesuffix('_v1');fn=getattr(loaded,'oracle_'+op)
        fn.argtypes=([C.c_void_p,C.c_void_p,C.c_uint32] if '_copy' in name else [C.c_void_p,C.c_uint32])
        fn.restype=C.c_uint64
    return loaded,dict(source=identity(source),library=identity(library),compiler=identity(compiler),
        lock=identity(LINUX_LOCK),upstream_commit=commit,argv=argv,exit_code=result.returncode,
        stdout=identity(output/'stdout'),stderr=identity(output/'stderr'),
        adaptation='Only unsigned-long signature types become uint32_t/uint64_t; locked function bodies and macros remain unchanged.')


def verify_oracle(row):
    text,commit=oracle_source()
    need(Path(row['source']['path']).read_text()==text and row['upstream_commit']==commit,'Wrong pinned Linux C source')
    need(row['lock']==identity(LINUX_LOCK) and row['exit_code']==0,'Changed Linux oracle lock/exit')
    for key in ('source','library','compiler','lock','stdout','stderr'):
        need(row[key]==identity(row[key]['path']),'Changed Linux oracle artifact')
    need(Path(row['stderr']['path']).read_bytes()==b'','Linux oracle diagnostics')


def call_oracle(loaded,case):
    status,expected=catalog.model(case['entry'],case['args']);need(status==0,'Invalid C oracle request')
    roots=[Buffer(payload,0) for payload in case['args'][:-1]]
    function=getattr(loaded,'oracle_'+case['entry'].removeprefix('native_linux_').removesuffix('_v1'))
    actual=function(*[root.address for root in roots],case['args'][-1]);complete=[root.complete() for root in roots]
    need(actual==0 and complete==[root.expected(payload) for root,payload in zip(roots,expected)],'Pinned Linux C differs')
    return dict(result=actual,complete_roots_hex=[data.hex() for data in complete])


def expected_mapping(payload,post,readonly):
    length=len(payload);size=((length+64+mmap.PAGESIZE-1)//mmap.PAGESIZE)*mmap.PAGESIZE
    initial=b'\xa5'*(size-length)+payload;observed=b'\xa5'*(size-length)+post
    return dict(logical_bytes=length,mapped_bytes=size,readonly_mapping=readonly,
        initial_complete_mapping_sha256=sha(initial),observed_complete_mapping_sha256=sha(observed),
        expected_complete_mapping_sha256=sha(observed),complete_mapping_matches=True,payload_hex=post.hex(),
        canaries_unchanged=True,exact_logical_end_has_prot_none_page=True,
        initial_complete_mapping_hex=initial.hex(),observed_complete_mapping_hex=observed.hex())


def protected_observation(loaded,case):
    status,post=catalog.model(case['entry'],case['args']);payloads=[bytes(x) for x in case['args'][:-1]]
    roots=[GuardedView(payload,readonly=index<len(payloads)-1,guard_end=True) for index,payload in enumerate(payloads)]
    try:
        args=[value for root in roots for value in (root.address,root.length)]+[case['args'][-1]]
        actual=loaded[case['entry']](*args);need(actual==status,'Protected graph/owner return differs')
        mappings=[]
        for root,expected in zip(roots,post):
            observed=root.check(expected)
            observed.update(initial_complete_mapping_hex=root.initial.hex(),
                observed_complete_mapping_hex=root.mapping[root.prefix:root.prefix+root.accessible_size].hex())
            mappings.append(observed)
        return dict(result=actual,roots=mappings)
    finally:
        for root in roots:root.close()


def protected_worker(output):
    candidate=graph.Loaded(json.loads((output/'graph/report.json').read_bytes()))
    original=native.Loaded(json.loads((output/'original-owner/report.json').read_bytes()))
    rows=[]
    for index,case in enumerate(catalog.protected_cases()):
        rows.append(dict(index=index,case=wire_case(case),candidate=protected_observation(candidate,case),
                         original_owner=protected_observation(original,case)))
    pointers=[]
    for entry,lengths,count,wanted in catalog.pointer_cases():
        args=[value for length in lengths for value in (0,length)]+[count]
        new,old=candidate[entry](*args),original[entry](*args)
        need(new==old==wanted,'NULL-backed bitmap admission differs')
        pointers.append(dict(entry=entry,lengths=lengths,raw_nbits=count,candidate=new,original_owner=old))
    candidate.check();original.check()
    print(json.dumps(dict(status='PASS',rows=rows,pointers=pointers,loaded_text_unchanged=True),separators=(',',':')))


def verify_protected(process):
    need(process['exit_code']==0 and type(process['exit_code']) is int,'Protected worker failed')
    for key in ('stdout','stderr'):need(identity(process[key]['path'])==process[key],'Protected worker data changed')
    need(Path(process['stderr']['path']).read_bytes()==b'','Protected diagnostics')
    with gzip.open(process['stdout']['path'],'rt') as stream:actual=json.load(stream)
    rows=[]
    for index,case in enumerate(catalog.protected_cases()):
        status,post=catalog.model(case['entry'],case['args']);payloads=[bytes(x) for x in case['args'][:-1]]
        expected=dict(result=status,roots=[expected_mapping(before,after,i<len(post)-1)
                      for i,(before,after) in enumerate(zip(payloads,post))])
        rows.append(dict(index=index,case=wire_case(case),candidate=expected,original_owner=expected))
    pointers=[dict(entry=e,lengths=l,raw_nbits=c,candidate=w,original_owner=w) for e,l,c,w in catalog.pointer_cases()]
    need(exact(actual,dict(status='PASS',rows=rows,pointers=pointers,loaded_text_unchanged=True)),'Protected complete observations differ')
    return dict(protected_cases=len(rows),pointer_cases=len(pointers),candidate_calls=len(rows)+len(pointers),
                original_owner_calls=len(rows)+len(pointers))


def run_controls(output,args):
    results=[]
    for name in catalog.CONTROLS:
        directory=output/name;directory.mkdir();caller,provider=catalog.mutate(name,author.SOURCE.read_text(),author.PROVIDER.read_text())
        caller_path,provider_path=directory/'caller.hepta',directory/'provider.hepta'
        caller_path.write_text(caller);provider_path.write_text(provider)
        built=graph.build(directory/'graph',args.core_compiler,args.disjoint_compiler_dir,caller=caller_path,provider=provider_path)
        loaded=graph.Loaded(built);case=catalog.control_case(name);root=Buffer(case['args'][0],0)
        actual=loaded[case['entry']](root.address,root.length,case['args'][-1]);observed=root.complete()
        wrong_status,wrong_post=catalog.control_model(name);good_status,good_post=catalog.model(case['entry'],case['args'])
        need(actual==wrong_status and observed==root.expected(wrong_post[0]),'Compiled incorrect control differs from exact model')
        need(actual!=good_status or observed!=root.expected(good_post[0]),'Compiled incorrect graph was not detected')
        loaded.check()
        results.append(dict(name=name,build_report=identity(directory/'graph/report.json'),case=wire_case(case),
            expected_result=good_status,expected_complete_roots_hex=expected_roots(good_post,0),
            actual_result=actual,actual_complete_roots_hex=[observed.hex()],native_calls=1,detected=True))
    return results


def verify_controls(rows):
    need(len(rows)==len(catalog.CONTROLS),'Missing compiled graph controls')
    for name,row in zip(catalog.CONTROLS,rows):
        need(row['build_report']==identity(row['build_report']['path']),'Changed incorrect graph report')
        built=json.loads(Path(row['build_report']['path']).read_bytes())
        caller,provider=catalog.mutate(name,author.SOURCE.read_text(),author.PROVIDER.read_text())
        for role,text in (('caller',caller),('provider',provider)):
            need(Path(built['objects'][role]['source']['path']).read_text()==text,'Wrong incorrect graph source')
        graph.verify_build(built)
        case=catalog.control_case(name);good_status,good_post=catalog.model(case['entry'],case['args'])
        wrong_status,wrong_post=catalog.control_model(name)
        expected=dict(name=name,build_report=row['build_report'],case=wire_case(case),
            expected_result=good_status,expected_complete_roots_hex=expected_roots(good_post,0),
            actual_result=wrong_status,actual_complete_roots_hex=expected_roots(wrong_post,0),native_calls=1,detected=True)
        need(exact(row,expected) and (good_status!=wrong_status or good_post!=wrong_post),'Changed exact incorrect graph observation')


def verify_report(report):
    need(not sys.flags.optimize,'Replay requires assertions')
    need(report['schema']==SCHEMA and report['status']=='PASS','Incomplete bitmap provider campaign')
    need(report['inputs']==source_binding(),'Campaign sources changed')
    need(report['guest_executions']==0 and report['default_runtime_integrated'] is False and report['full_linux_acceptance']=='HOLD',
         'Qualification scope changed')
    need(report['all_roots_and_guards_compared'] is True and report['loaded_text_unchanged'] is True,'Incomplete full-byte observation')
    for key in ('graph_build','original_owner_build','journal','protected_process'):
        need(report[key]==identity(report[key]['path']),'Changed campaign artifact: '+key)
    built=json.loads(Path(report['graph_build']['path']).read_bytes())
    need(built['objects']['caller']['source']==identity(author.SOURCE) and
         built['objects']['provider']['source']==identity(author.PROVIDER),'Production graph source differs')
    graph.verify_build(built)
    original=json.loads(Path(report['original_owner_build']['path']).read_bytes())
    need(original['source']==identity(author.ORIGINAL) and original['exports']==author.EXPORTS,'Wrong frozen original owner')
    native.verify_build(original);verify_oracle(report['linux_reference'])
    counts=Counter();linux_count=0;total=0
    with gzip.open(report['journal']['path'],'rt') as stream:
        for index,case in enumerate(catalog.original_cases()):
            for alignment in catalog.ALIGNMENTS:
                row=json.loads(next(stream));need(exact(row,expected_observation(index,case,alignment)),'Full original-catalog observation differs')
                counts[case['entry']]+=1;linux_count+=row['linux'] is not None;total+=1
        need(stream.read()=='','Trailing ordinary observations')
    need(report['original_cases']==3006 and report['alignments']==list(catalog.ALIGNMENTS),'Original catalog selection changed')
    need(report['candidate_calls']==report['original_owner_calls']==total and report['calls_by_entry']==dict(counts) and
         report['linux_oracle_calls']==linux_count,'Ordinary execution totals changed')
    protected=verify_protected(json.loads(Path(report['protected_process']['path']).read_bytes()))
    need(report['protected']==protected,'Protected totals changed')
    verify_controls(report['controls'])
    return dict(status='PASS',original_cases=3006,alignments=8,candidate_observations=total,
        original_owner_observations=total,linux_oracle_observations=linux_count,
        protected_candidate_observations=protected['candidate_calls'],protected_original_owner_observations=protected['original_owner_calls'],
        compiled_incorrect_graphs=len(catalog.CONTROLS),new_subject_calls=0,new_subject_compiles=0,new_library_loads=0)


def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),inputs=source_binding(),
                guest_executions=0,default_runtime_integrated=False,full_linux_acceptance='HOLD')
    try:
        built=graph.build(output/'graph',args.core_compiler,args.disjoint_compiler_dir)
        old_build=native.build(output/'original-owner',author.ORIGINAL,author.EXPORTS,args.core_compiler,args.disjoint_compiler_dir)
        report.update(graph_build=identity(output/'graph/report.json'),original_owner_build=identity(output/'original-owner/report.json'))
        candidate,original=graph.Loaded(built),native.Loaded(old_build)
        oracle,report['linux_reference']=build_oracle(output/'linux-reference')
        counts=Counter();total=linux_count=0;journal=output/'observations.jsonl.gz'
        with gzip.open(journal,'xt') as stream:
            for index,case in enumerate(catalog.original_cases()):
                for alignment in catalog.ALIGNMENTS:
                    new=call_native(candidate,case,alignment);old=call_native(original,case,alignment)
                    linux=call_oracle(oracle,case) if new['result']==0 else None
                    row=dict(index=index,alignment=alignment,case=wire_case(case),candidate=new,original_owner=old,linux=linux)
                    need(row==expected_observation(index,case,alignment),'Full graph/owner/Linux observation differs')
                    stream.write(json.dumps(row,separators=(',',':'))+'\n')
                    counts[case['entry']]+=1;total+=1;linux_count+=linux is not None
        candidate.check();original.check()
        argv=[sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--protected-worker',str(output)]
        process=subprocess.run(argv,capture_output=True,timeout=180)
        (output/'protected.stdout.json.gz').write_bytes(gzip.compress(process.stdout,mtime=0))
        (output/'protected.stderr').write_bytes(process.stderr)
        receipt=dict(argv=argv,exit_code=process.returncode,stdout=identity(output/'protected.stdout.json.gz'),stderr=identity(output/'protected.stderr'))
        save(output/'protected-process.json',receipt);protected=verify_protected(receipt)
        controls=run_controls(output,args)
        report.update(status='PASS',original_cases=3006,alignments=list(catalog.ALIGNMENTS),candidate_calls=total,
            original_owner_calls=total,calls_by_entry=dict(counts),linux_oracle_calls=linux_count,protected=protected,controls=controls,
            journal=identity(journal),protected_process=identity(output/'protected-process.json'),
            all_roots_and_guards_compared=True,loaded_text_unchanged=True)
        need(report['inputs']==source_binding(),'Sources changed during campaign')
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:save(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','candidate_calls','original_owner_calls','linux_oracle_calls','protected')}))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('core-compiler','disjoint-compiler-dir','output','verify-only','protected-worker'):parser.add_argument('--'+key,type=Path)
    args=parser.parse_args()
    if args.protected_worker:return protected_worker(args.protected_worker)
    if args.verify_only:print(json.dumps(verify_report(json.loads(args.verify_only.read_bytes()))));return
    if not all((args.core_compiler,args.disjoint_compiler_dir,args.output)):parser.error('Run requires output and compilers')
    campaign(args)
if __name__=='__main__':main()
