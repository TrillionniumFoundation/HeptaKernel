#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute five HIA string entries against pinned Linux C and byte-slice oracles."""
from __future__ import annotations
import argparse
import ast
from collections import Counter
import ctypes as C
import gzip
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'),str(ROOT/'tools')]
import hia_primitives_native as native
import author_linux_string_search_v2 as author
import linux_string_search_v2_cases as corpus
from hia_link_views_support import GuardedView
SOURCE, CONTRACT, EXPORTS = author.SOURCE, author.CONTRACT, author.EXPORTS
MASK, INVALID = corpus.MASK, corpus.INVALID
REFERENCE = ROOT/'tests/linux_reference/bitmap_replace_locked/lib/string.c'
REFERENCE_LOCK = ROOT/'compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json'


def encoded(value): return json.dumps(value,sort_keys=True,separators=(',',':'))

def same(actual,expected,message): native.require(encoded(actual)==encoded(expected),message)


def source_inputs():
    paths={Path(__file__).resolve(),Path(corpus.__file__).resolve(),Path(author.__file__).resolve(),
           Path(native.__file__).resolve(),SOURCE,CONTRACT,REFERENCE,REFERENCE_LOCK,
           native.stack.POLICY,native.prelink.LOCK_PATH,native.prelink.SOURCE,
           *native.disjoint.input_paths()}
    lock=json.loads(native.prelink.LOCK_PATH.read_bytes())
    paths.update(ROOT/name for name in lock['preserved_inputs'])
    queue=list(paths); visited=set()
    while queue:
        path=queue.pop()
        if path in visited or path.suffix!='.py': continue
        visited.add(path)
        for node in ast.walk(ast.parse(path.read_text())):
            names=([x.name for x in node.names] if isinstance(node,ast.Import) else
                   [node.module] if isinstance(node,ast.ImportFrom) and node.module else [])
            for name in names:
                for folder in ('tests','tools'):
                    dep=ROOT/folder/(name.split('.')[0]+'.py')
                    if dep.is_file() and dep not in paths: paths.add(dep);queue.append(dep)
    return {str(p.relative_to(ROOT)):native.identity(p) for p in sorted(paths)}


class Buffer:
    def __init__(self,payload,alignment=0):
        self.offset=32+alignment;self.length=len(payload)
        self.initial=b'\xa5'*self.offset+payload+b'\x5a'*32
        self.storage=(C.c_ubyte*len(self.initial)).from_buffer_copy(self.initial)
        self.address=C.addressof(self.storage)+self.offset
    def complete(self): return bytes(self.storage)


def words(views,args): return [w for v in views for w in (v.address,v.length)]+list(args)


def entry(name): return 'native_linux_'+name+'_v2'


def record(index,name,data,args,label,result,after=None,reference_result=None):
    before=[b'\xa5'*(32+(index+i)%8)+payload+b'\x5a'*32 for i,payload in enumerate(data)]
    return dict(index=index,name=name,args=args,label=label,result=result,
                before_hex=[x.hex() for x in before],after_hex=[x.hex() for x in (before if after is None else after)],
                reference_result=reference_result)


def reference_text():
    raw=REFERENCE.read_bytes();lock=json.loads(REFERENCE_LOCK.read_bytes())
    row,=[x for x in lock['files'] if x['upstream_path']=='lib/string.c']
    native.require(len(raw)==row['bytes'] and native.sha(raw)==row['sha256'],'Linux source differs')
    definitions=[]
    for name in corpus.NAMES:
        signature=('int ' if name in corpus.NAMES[:2] else r'char \*')+name
        matches=re.findall(r'(?m)^'+signature+r'\([^\n]*\)\n\{[\s\S]*?^\}\n',raw.decode())
        native.require(len(matches)==1,'Missing exact Linux definition '+name)
        definitions.append(matches[0])
    return '#include <stddef.h>\n'+''.join('#define '+n+' oracle_'+n+'\n' for n in corpus.NAMES)+'\n'.join(definitions)


def linux_reference(output):
    cfile=output/'linux-reference.c';cfile.write_text(reference_text())
    library=output/'linux-reference.so';cc=shutil.which('cc')
    native.require(cc is not None,'C compiler required for pinned Linux oracle')
    cc=str(Path(cc).resolve())
    argv=[cc,'-std=gnu11','-O2','-fno-builtin','-fno-strict-aliasing','-fno-tree-loop-distribute-patterns',
          '-shared','-fPIC','-Wl,-Bsymbolic','-Wl,-z,noexecstack','-o',str(library),str(cfile)]
    result=subprocess.run(argv,capture_output=True,timeout=60)
    (output/'linux-reference.stdout').write_bytes(result.stdout)
    (output/'linux-reference.stderr').write_bytes(result.stderr)
    native.require(result.returncode==0 and not result.stderr,'Linux oracle compilation failed')
    loaded=C.CDLL(str(library))
    for name in corpus.NAMES:
        fn=getattr(loaded,'oracle_'+name)
        fn.argtypes=([C.c_void_p,C.c_void_p]+([C.c_size_t] if name=='strncmp' else [])
                     if name in corpus.NAMES[:2] else [C.c_void_p,C.c_int])
        fn.restype=C.c_int if name in corpus.NAMES[:2] else C.c_void_p
    return loaded,dict(source=native.identity(REFERENCE),lock=native.identity(REFERENCE_LOCK),
        extracted=native.identity(cfile),library=native.identity(library),compiler=native.identity(cc),
        stdout=native.identity(output/'linux-reference.stdout'),stderr=native.identity(output/'linux-reference.stderr'),
        exit_code=result.returncode,argv=argv)


def compare_linux(library,name,data,args,index):
    roots=[Buffer(payload,(index+i)%8) for i,payload in enumerate(data)]
    fn=getattr(library,'oracle_'+name)
    if name in corpus.NAMES[:2]:
        value=fn(roots[0].address,roots[1].address,*args)&MASK
    else:
        pointer=fn(roots[0].address,C.c_int(args[0]&0xffffffff))
        value=MASK if pointer is None else pointer-roots[0].address
    native.require(value==corpus.expected(name,data,args),'Pinned Linux result differs')
    native.require(all(r.complete()==r.initial for r in roots),'Linux oracle changed roots')
    return value


def protected_worker(build_report,trace_path):
    built=json.loads(Path(build_report).read_bytes());loaded=native.Loaded(built)
    calls=0;counts=Counter()
    with gzip.open(trace_path,'xt',encoding='utf-8') as stream:
        for index,(name,data,args,label) in enumerate(corpus.protected_cases()):
            views=[GuardedView(p,readonly=True,guard_end=True) for p in data]
            try:
                value=loaded[entry(name)](*words(views,args))
                native.require(value==corpus.expected(name,data,args),'Protected result differs')
                observed=[]
                for view,payload in zip(views,data):
                    view.check(payload)
                    observed.append(dict(before_hex=view.initial.hex(),
                        after_hex=view.mapping[view.prefix:view.prefix+view.accessible_size].hex()))
                stream.write(encoded(dict(kind='guarded',index=index,name=name,args=args,result=value,roots=observed))+'\n')
                calls+=1;counts['guarded']+=1
            finally:
                for view in views: view.close()
        for index,(name,payload,left,right,args) in enumerate(corpus.alias_cases()):
            view=GuardedView(payload,readonly=True,guard_end=True)
            try:
                value=loaded[entry(name)](view.address+left,len(payload)-left,view.address+right,len(payload)-right,*args)
                native.require(value==corpus.expected(name,[payload[left:],payload[right:]],args),'Aliased result differs')
                view.check(payload)
                stream.write(encoded(dict(kind='alias',index=index,name=name,args=args,left=left,right=right,result=value,
                    before_hex=view.initial.hex(),after_hex=view.mapping[view.prefix:view.prefix+view.accessible_size].hex()))+'\n')
                calls+=1;counts['alias']+=1
            finally: view.close()
        view=GuardedView(b'',readonly=True,guard_end=True)
        try:
            for index,(name,lengths,args,expected) in enumerate(corpus.inaccessible_cases()):
                value=loaded[entry(name)](*[w for length in lengths for w in (view.address,length)],*args)
                native.require(value==expected,'Inaccessible input touched or accepted')
                stream.write(encoded(dict(kind='inaccessible',index=index,name=name,lengths=list(lengths),args=args,result=value))+'\n')
                calls+=1;counts['inaccessible']+=1
        finally: view.close()
    loaded.check()
    print(encoded(dict(status='PASS',protected_calls=calls,categories=dict(counts),trace=native.identity(trace_path))))


def protected_expected():
    page=4096
    def mapping(payload):
        size=((len(payload)+64+page-1)//page)*page
        return (b'\xa5'*(size-len(payload))+payload).hex()
    for index,(name,data,args,label) in enumerate(corpus.protected_cases()):
        roots=[dict(before_hex=mapping(p),after_hex=mapping(p)) for p in data]
        yield dict(kind='guarded',index=index,name=name,args=args,result=corpus.expected(name,data,args),roots=roots)
    for index,(name,payload,left,right,args) in enumerate(corpus.alias_cases()):
        yield dict(kind='alias',index=index,name=name,args=args,left=left,right=right,
            result=corpus.expected(name,[payload[left:],payload[right:]],args),
            before_hex=mapping(payload),after_hex=mapping(payload))
    for index,(name,lengths,args,expected) in enumerate(corpus.inaccessible_cases()):
        yield dict(kind='inaccessible',index=index,name=name,lengths=list(lengths),args=args,result=expected)


def verify_protected(report):
    process=json.loads(Path(report['protected_process']['path']).read_bytes())
    native.require(type(process['exit_code']) is int and process['exit_code']==0,'Protected process failed')
    for key in ('stdout','stderr'):
        same(native.identity(process[key]['path']),process[key],'Changed protected '+key)
    native.require(not Path(process['stderr']['path']).read_bytes(),'Protected diagnostics')
    output=json.loads(Path(process['stdout']['path']).read_bytes())
    same(output,report['protected'],'Protected report differs')
    same(native.identity(output['trace']['path']),output['trace'],'Changed protected trace')
    counts=Counter();count=0
    with gzip.open(output['trace']['path'],'rt',encoding='utf-8') as stream:
        for expected in protected_expected():
            line=stream.readline();native.require(bool(line),'Missing protected row')
            same(json.loads(line),expected,'Changed protected observation')
            counts[expected['kind']]+=1;count+=1
        native.require(stream.read()=='','Trailing protected rows')
    same(output,dict(status='PASS',protected_calls=count,categories=dict(counts),trace=output['trace']),'Protected counts differ')
    same(process['argv'],[report['python']['path'],'-I','-S','-B',report['runner']['path'],
        '--protected-worker',report['build_report']['path'],'--protected-trace',output['trace']['path']],
        'Protected command differs')
    return count


def verify_report(report):
    native.require(report['schema']=='heptakernel.linux-string-search-v2-native.v1' and report['status']=='PASS','Incomplete qualification')
    same(report['scope'],dict(guest_executions=0,default_runtime_integrated=False,full_linux_acceptance='HOLD'),'Unexpected scope')
    same(report['observed'],dict(complete_roots=True,complete_guards=True,loaded_text_unchanged=True),'Incomplete observations')
    same(report['runner'],native.identity(__file__),'Runner changed')
    same(report['contract'],native.identity(CONTRACT),'Contract changed')
    same(report['source_inputs'],source_inputs(),'Source closure changed')
    native.require(report['literal_controls']==corpus.literal_controls() and type(report['literal_controls']) is int,'Literal count differs')
    for name,row in report['source_inputs'].items():
        raw=(Path(report['source_snapshot'])/name).read_bytes()
        native.require(len(raw)==row['bytes'] and native.sha(raw)==row['sha256'],'Snapshot differs '+name)
    for key in ('runner','contract','journal','build_report','protected_process','python'):
        same(native.identity(report[key]['path']),report[key],'Changed '+key)
    built=json.loads(Path(report['build_report']['path']).read_bytes())
    same(built['exports'],EXPORTS,'Exports differ')
    same(built['source'],native.identity(SOURCE),'Source differs')
    native.verify_build(built)
    author.check()
    reference=report['linux_reference']
    for key in ('source','lock','extracted','library','compiler','stdout','stderr'):
        same(native.identity(reference[key]['path']),reference[key],'Changed Linux oracle '+key)
    same(reference['source'],native.identity(REFERENCE),'Unexpected Linux source')
    same(reference['lock'],native.identity(REFERENCE_LOCK),'Unexpected Linux lock')
    native.require(Path(reference['extracted']['path']).read_text()==reference_text(),'Changed extracted Linux definitions')
    native.require(type(reference['exit_code']) is int and reference['exit_code']==0 and
        not Path(reference['stderr']['path']).read_bytes(),'Failed reference compile')
    cc=reference['compiler']['path']
    same(reference['argv'],[cc,'-std=gnu11','-O2','-fno-builtin','-fno-strict-aliasing','-fno-tree-loop-distribute-patterns',
        '-shared','-fPIC','-Wl,-Bsymbolic','-Wl,-z,noexecstack','-o',reference['library']['path'],reference['extracted']['path']],
        'Reference command differs')
    counts=Counter();oracle_count=0;refused=0
    with gzip.open(report['journal']['path'],'rt',encoding='utf-8') as stream:
        for index,(name,data,args,label) in enumerate(corpus.cases()):
            expected=corpus.expected(name,data,args)
            ref=None if expected==INVALID else expected
            line=stream.readline();native.require(bool(line),'Missing native observation')
            same(json.loads(line),record(index,name,data,args,label,expected,reference_result=ref),'Saved observation differs')
            counts[name]+=1;oracle_count+=expected!=INVALID;refused+=expected==INVALID
        native.require(stream.read()=='','Trailing native observations')
    same(report['native_calls_by_function'],dict(counts),'Function counts differ')
    same(report['native_calls'],sum(counts.values()),'Native call total differs')
    same(report['linux_oracle_calls'],oracle_count,'Linux reference count differs')
    same(report['bounded_refusals'],refused,'Bounded refusal count differs')
    protected=verify_protected(report)
    return dict(status='PASS',saved_observations=sum(counts.values()),linux_oracle_observations=oracle_count,
        bounded_refusals=refused,protected_observations=protected,new_subject_calls=0,new_subject_compiles=0,new_library_loads=0)


def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.linux-string-search-v2-native.v1',status='FAIL',output=str(output),
        scope=dict(guest_executions=0,default_runtime_integrated=False,full_linux_acceptance='HOLD'),
        runner=native.identity(__file__),contract=native.identity(CONTRACT),python=native.identity(sys.executable))
    try:
        author.check();report['literal_controls']=corpus.literal_controls()
        report['source_inputs']=source_inputs();report['source_snapshot']=str(output/'source')
        for name,row in report['source_inputs'].items():
            target=output/'source'/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(Path(row['path']).read_bytes())
        if args.build_report:
            build_path=args.build_report.resolve();built=json.loads(build_path.read_bytes())
            same(built['exports'],EXPORTS,'Prebuilt exports differ')
            same(built['source'],native.identity(SOURCE),'Prebuilt source differs')
            native.verify_build(built)
        else:
            built=native.build(output/'build',SOURCE,EXPORTS,args.core_compiler,args.disjoint_compiler_dir)
            build_path=output/'build/report.json'
        report['build_report']=native.identity(build_path)
        loaded=native.Loaded(built)
        reference,report['linux_reference']=linux_reference(output)
        counts=Counter();oracle_count=0;refused=0
        journal=output/'observations.jsonl.gz'
        with gzip.open(journal,'xt',encoding='utf-8') as stream:
            for index,(name,data,scalars,label) in enumerate(corpus.cases()):
                roots=[Buffer(p,(index+i)%8) for i,p in enumerate(data)]
                value=loaded[entry(name)](*words(roots,scalars))
                expected=corpus.expected(name,data,scalars)
                native.require(value==expected,f'Native result differs: {index} {name} {scalars}: {value} != {expected}')
                after=[r.complete() for r in roots]
                native.require(all(raw==root.initial for raw,root in zip(after,roots)),f'Native root/guard changed: {index}')
                ref=None
                if expected!=INVALID:
                    ref=compare_linux(reference,name,data,scalars,index);oracle_count+=1
                else: refused+=1
                stream.write(encoded(record(index,name,data,scalars,label,value,after,ref))+'\n')
                counts[name]+=1
        loaded.check();native.verify_build(built)
        protected_argv=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),
            '--protected-worker',str(build_path),'--protected-trace',str(output/'protected.jsonl.gz')]
        protected=subprocess.run(protected_argv,capture_output=True,timeout=180)
        (output/'protected.stdout').write_bytes(protected.stdout);(output/'protected.stderr').write_bytes(protected.stderr)
        native.save(output/'protected-process.json',dict(argv=protected_argv,exit_code=protected.returncode,
            stdout=native.identity(output/'protected.stdout'),stderr=native.identity(output/'protected.stderr')))
        report['protected_process']=native.identity(output/'protected-process.json')
        native.require(protected.returncode==0 and not protected.stderr,'Protected worker failed')
        report['protected']=json.loads(protected.stdout)
        same(source_inputs(),report['source_inputs'],'Sources changed during execution')
        report.update(status='PASS',native_calls=sum(counts.values()),native_calls_by_function=dict(counts),
            linux_oracle_calls=oracle_count,bounded_refusals=refused,journal=native.identity(journal),
            observed=dict(complete_roots=True,complete_guards=True,loaded_text_unchanged=True))
        report['saved_replay']=verify_report(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally: native.save(output/'report.json',report)
    print(encoded({key:report[key] for key in ('status','native_calls','native_calls_by_function','linux_oracle_calls','bounded_refusals','protected','saved_replay')}))


def main():
    import mmap
    native.require(not sys.flags.optimize and mmap.PAGESIZE==4096,'Requires assertions and 4096-byte host pages')
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output','build-report','verify-only','protected-worker','protected-trace'):
        parser.add_argument('--'+name,type=Path)
    args=parser.parse_args()
    if args.protected_worker:
        if not args.protected_trace: parser.error('--protected-worker requires --protected-trace')
        return protected_worker(args.protected_worker,args.protected_trace)
    if args.verify_only:
        print(encoded(verify_report(json.loads(args.verify_only.read_bytes()))));return
    if not args.output or not (args.build_report or (args.core_compiler and args.disjoint_compiler_dir)):
        parser.error('requires --output and --build-report or both compiler selections')
    campaign(args)


if __name__=='__main__': main()
