#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify HIA owned-vector capture with real ordinary ownership providers.

Positive host calls use an explicit C transport double. The real privileged
transfer is retained separately; no privileged copy-success or guest is claimed.
"""
from __future__ import annotations
import argparse,collections,contextlib,ctypes as C,gzip,hashlib,json,os,shutil,struct,subprocess,sys
from pathlib import Path
from unittest.mock import patch
if sys.flags.optimize or not __debug__:
    raise SystemExit('Capture qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_production_exec_capture_v1_build_support as support
import disk_init_production_exec_capture_v1_cases as reference
from hia_link_scalar_support import elf
SCHEMA='heptakernel.disk-init-production-exec-capture-host.v1'
sha=support.sha;identity=support.identity;write_json=support.write_json
ARGTYPES=[C.c_void_p,C.c_uint64]*3
TRANSPORT=r'''
#include <stdint.h>
#include <stddef.h>
struct Page { uint64_t address; const unsigned char *data; };
static struct Page pages[80];
static uint64_t page_count,call_count,selected_mode,selected_call;
static unsigned char trace[4096][256];
static uint64_t rd(const unsigned char *p,size_t at) {
    uint64_t v=0;for(unsigned i=0;i<8;i++)v|=(uint64_t)p[at+i]<<(8*i);return v;
}
static void wr(unsigned char *p,size_t at,uint64_t v) {
    for(unsigned i=0;i<8;i++)p[at+i]=(unsigned char)(v>>(8*i));
}
void capture_transport_reset(uint64_t mode,uint64_t at) {
    page_count=0;call_count=0;selected_mode=mode;selected_call=at;
}
uint64_t capture_transport_add(uint64_t address,const unsigned char *data,uint64_t length) {
    if(page_count>=80 || address%4096 || length!=4096)return 1;
    for(uint64_t i=0;i<page_count;i++)if(pages[i].address==address)return 2;
    pages[page_count].address=address;pages[page_count].data=data;page_count++;return 0;
}
const unsigned char *capture_transport_trace(void) { return &trace[0][0]; }
uint64_t capture_transport_bytes(void) { return call_count*256; }
uint64_t native_disk_init_usercopy(const unsigned char *plan,uint64_t pn,
        const unsigned char *owners,uint64_t on,unsigned char *stage,uint64_t sn) {
    if(pn!=192 || on!=65600 || sn!=4096 || call_count>=4096)return (uint64_t)-22;
    uint64_t index=++call_count,mode=index==selected_call?selected_mode:0;
    uint64_t address=rd(plan,24),requested=rd(plan,32),prefix=rd(plan,40),result=prefix;
    if(prefix>4096 || prefix>requested)result=(uint64_t)-5;
    else if(mode==1)result=(uint64_t)-16;
    else if(mode==2)result=prefix+1;
    else if(mode==4)result=(uint64_t)-5;
    else {
        for(uint64_t i=0;i<prefix;i++) {
            uint64_t current=address+i,base=current&~(uint64_t)4095;
            const unsigned char *page=0;
            for(uint64_t k=0;k<page_count;k++)if(pages[k].address==base)page=pages[k].data;
            if(!page){result=(uint64_t)-14;break;}
            stage[i]=page[current-base];
        }
        if(mode==3)result=prefix?prefix-1:1;
        if(mode==5 && prefix)stage[0]^=1;
    }
    unsigned char *event=trace[index-1];
    wr(event,0,index);wr(event,8,mode);wr(event,16,address);wr(event,24,requested);
    wr(event,32,prefix);wr(event,40,result);wr(event,48,rd(owners,272));wr(event,56,rd(plan,48));
    for(unsigned i=0;i<192;i++)event[64+i]=plan[i];
    return result;
}
'''

def command(output,label,argv,*,pass_fds=()):
    p=subprocess.run(list(map(str,argv)),capture_output=True,pass_fds=pass_fds,timeout=90)
    row=dict(argv=list(map(str,argv)),exit_code=p.returncode)
    for stream in ('stdout','stderr'):
        path=output/(label+'.'+stream);path.write_bytes(getattr(p,stream));row[stream]=identity(path)
    assert p.returncode==0,(row,p.stderr)
    return row

def control_graph(output,built,caller=None):
    output.mkdir(parents=True,exist_ok=False)
    compiler=Path(shutil.which('gcc')).resolve();linker=Path(shutil.which('ld')).resolve()
    source=output/'transport.c';source.write_text(TRANSPORT);obj=output/'transport.o'
    compile_call=command(output,'compile-transport',[compiler,'-std=c11','-O2','-fPIC','-ffreestanding',
        '-fno-builtin','-fno-stack-protector','-fno-tree-loop-distribute-patterns','-c',source,'-o',obj])
    caller_path=Path(built['caller']['object']['path']) if caller is None else Path(caller)
    ordinary=built['retained_providers']['ordinary_report']['graph']['object_paths']
    paths=[caller_path,*map(Path,ordinary),obj]
    hashes=[sha(p.read_bytes()) for p in paths];library=output/'capture-host.so'
    with support.retained.sealed_objects(paths,hashes) as sealed:
        linked=command(output,'link',[linker,'-shared','-Bsymbolic','--no-undefined','-z','noexecstack',
            '-o',library,*sealed['paths']],pass_fds=sealed['descriptors'])
        support.retained.verify_originals(paths,sealed['payloads'])
        seal=dict(object_sha256=hashes,seals=sealed['seals'],immutable_memfd_inputs=True)
    caller_binding=support.contract.linked_binding(caller_path.read_bytes(),library,
        imports=support.IMPORTS,exports=support.EXPORTS)
    ordinary_binding=support.planner.linked_bindings([Path(p).read_bytes() for p in ordinary],library)
    return dict(source=identity(source),object=identity(obj),compiler=identity(compiler),linker=identity(linker),
        compile=compile_call,link=linked,object_paths=list(map(str,paths)),object_sha256=hashes,
        sealed_inputs=seal,library=identity(library),caller_binding=caller_binding,
        ordinary_binding=ordinary_binding,transport='C-double',real_physical_transport=False)

class Buffer:
    def __init__(self,data,seed):
        self.data=bytes(data);self.guard=reference.pattern(64,seed)
        raw=self.guard+self.data+self.guard;self.storage=C.create_string_buffer(raw,len(raw))
        self.address=C.addressof(self.storage)+64
    def read(self):
        raw=self.storage.raw
        return raw[64:64+len(self.data)]
    def full(self):
        self.read();return self.storage.raw

def load_library(path):
    library=C.CDLL(str(path));fn=getattr(library,support.EXPORT)
    fn.argtypes=ARGTYPES;fn.restype=C.c_uint64
    return library,fn

def loaded_text(library,fn,path,export=support.EXPORT):
    parsed=elf(Path(path).read_bytes());text=parsed['sections']['.text'];symbol=parsed['symbols'][export]
    base=C.cast(fn,C.c_void_p).value-symbol['value']+text['address']
    raw=C.string_at(base,text['size']);assert raw==text['data']
    return dict(bytes=len(raw),sha256=sha(raw),complete_loaded_text_unchanged=True)


class Harness:
    def __init__(self,graph):
        self.graph=graph;self.library,self.fn=load_library(graph['library']['path'])
        self.library.capture_transport_reset.argtypes=[C.c_uint64,C.c_uint64]
        self.library.capture_transport_reset.restype=None
        self.library.capture_transport_add.argtypes=[C.c_uint64,C.c_void_p,C.c_uint64]
        self.library.capture_transport_add.restype=C.c_uint64
        self.library.capture_transport_trace.argtypes=[];self.library.capture_transport_trace.restype=C.c_void_p
        self.library.capture_transport_bytes.argtypes=[];self.library.capture_transport_bytes.restype=C.c_uint64
    def invoke(self,case):
        roots=[Buffer(case[key],1000+i) for i,key in enumerate(('raw','owners','before'))]
        pages={a:Buffer(v,2000+i) for i,(a,v) in enumerate(sorted(case['pages'].items()))}
        self.library.capture_transport_reset(case['mode'],case['trigger'])
        for address,buffer in pages.items():
            assert self.library.capture_transport_add(address,buffer.address,len(buffer.data))==0
        arguments=[v for buffer in roots for v in (buffer.address,len(buffer.data))]
        ranges=sorted((b.address,b.address+len(b.data)) for b in [*roots,*pages.values()])
        assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
        value=self.fn(*arguments);observed=[b.read() for b in roots]
        count=self.library.capture_transport_bytes();assert count%256==0 and count<=4096*256
        trace=C.string_at(self.library.capture_transport_trace(),count)
        after_pages={a:b.read() for a,b in pages.items()}
        guards=[dict(expected=b.guard.hex(),full=b.full()) for b in [*roots,*pages.values()]]
        return dict(status=value,roots=observed,pages=after_pages,trace=trace,
                    guards=guards,allocation_ranges=[list(r) for r in ranges])

class Store:
    def __init__(self,output):
        self.output=output;self.root=output/'roots';self.root.mkdir();self.entries={}
    def put(self,raw):
        raw=bytes(raw);digest=sha(raw)
        if digest not in self.entries:
            path=self.root/(digest+'.bin.gz');path.write_bytes(gzip.compress(raw,mtime=0))
            self.entries[digest]=dict(sha256=digest,bytes=len(raw),file=identity(path))
        return self.entries[digest]
    def case(self,row):
        return dict(name=row['name'],mode=row['mode'],trigger=row['trigger'],
            roots=[self.put(row[k]) for k in ('raw','owners','before')],
            pages={str(a):self.put(v) for a,v in sorted(row['pages'].items())})
    def observation(self,row):
        return dict(status=row['status'],roots=[self.put(v) for v in row['roots']],
            pages={str(a):self.put(v) for a,v in sorted(row['pages'].items())},
            transport_trace=self.put(row['trace']),
            guards=[dict(expected=g['expected'],full=self.put(g['full'])) for g in row['guards']],
            allocation_ranges=row['allocation_ranges'])

def assert_observation(case,expected,actual):
    assert actual['status']==expected['status'],(case['name'],'status',actual['status'],expected['status'])
    assert actual['roots']==[case['raw'],case['owners'],expected['output']],(case['name'],'complete roots')
    assert actual['pages']==case['pages'],(case['name'],'readonly source pages')
    assert actual['trace']==expected['transport_trace'],(case['name'],'transport sequence')
    data=[*actual['roots'],*[v for _,v in sorted(actual['pages'].items())]]
    assert len(data)==len(actual['guards'])
    for guard,value in zip(actual['guards'],data,strict=True):
        pattern=bytes.fromhex(guard['expected'])
        assert len(pattern)==64 and guard['full']==pattern+value+pattern,(case['name'],'full guard bytes')
    if expected['status']==0:
        assert reference.captured_vectors(actual['roots'][2])==reference.source_vectors(
            case['pages'],reference.get(case['raw'],80),reference.get(case['raw'],88)),case['name']
    elif (len(case['raw']),len(case['owners']),len(case['before']))==(160,65600,8768) and reference.get(case['raw'],112)&0xffffffff==59:
        assert reference.get(actual['roots'][2],0)==0


def vector_setup(path):
    import disk_init_production_exec_vectors_v1_build_support as builder
    import test_disk_init_production_exec_vectors_v1 as model
    report=json.loads(Path(path).read_bytes());builder.verify(report)
    library=C.CDLL(report['shared_library']['path']);fn=getattr(library,builder.EXPORT)
    fn.argtypes=[C.c_void_p,C.c_uint64]*2;fn.restype=C.c_uint64
    return builder,model,report,library,fn

def consume_vectors(output,index,components,store):
    builder,model,built,library,fn=components
    query=model.request(output[reference.WINDOW_AT:reference.WINDOW_AT+4096],
                        reference.get(output,32),reference.get(output,40))
    before=reference.pattern(model.R,9000+index)
    expected=model.model(query,(model.Q,model.R),before)
    q,r=Buffer(query,3101),Buffer(before,3102)
    status=fn(q.address,len(query),r.address,len(before))
    after=[q.read(),r.read()]
    row=dict(input=store.put(query),before=store.put(before),status=status,
             after=[store.put(v) for v in after],expected_status=expected[0],
             guards=[dict(expected=b.guard.hex(),full=store.put(b.full())) for b in (q,r)])
    assert status==expected[0] and after==[query,expected[1]]
    for b,value in ((q,query),(r,expected[1])):
        assert b.full()==b.guard+value+b.guard
    return row

def production_refusals(built,cases,store):
    library,fn=load_library(built['production_graph']['shared_library']['path']);rows=[]
    selected=[r for r in cases if r['name'] in ('root-extent-0-159','root-extent-1-65599',
               'root-extent-2-8767','different-low-syscall-60','null-vectors')]
    assert len(selected)==5
    for row in selected:
        roots=[Buffer(row[k],5000+i) for i,k in enumerate(('raw','owners','before'))]
        status=fn(*[v for b in roots for v in (b.address,len(b.data))])
        after=[b.read() for b in roots]
        if row['name']=='null-vectors':
            expected=reference.oracle(row['raw'],row['owners'],row['before'],row['pages'],mode=1,trigger=1)
            assert expected['signed_status']==-16
        else:
            expected=reference.oracle(row['raw'],row['owners'],row['before'],row['pages'])
        record=dict(name=row['name'],input=store.case(row),status=status,
                    after=[store.put(v) for v in after],
                    guards=[dict(expected=b.guard.hex(),full=store.put(b.full())) for b in roots],
                    provider_graph='four-real-HIA-objects',
                    outcome='host-interrupt-flag-refusal' if row['name']=='null-vectors' else 'early-refusal')
        rows.append(record)
        assert status==expected['status'] and after==[row['raw'],row['owners'],expected['output']]
        for b,value in zip(roots,after,strict=True):assert b.full()==b.guard+value+b.guard
    return rows,loaded_text(library,fn,built['production_graph']['shared_library']['path'])

def compile_mutation(output,built,label):
    import re
    output.mkdir(parents=True,exist_ok=False);source=support.author.SOURCE.read_text()
    if label=='truncate-vector-address':
        begin=source.index('fn cap_vector(');end=source.index('\nblock begin(',begin)
        part=source[begin:end]
        pattern=r'  (\w+):u64 = call\(work,(\w+)\) \{"function":"cap_word"\}'
        matches=list(re.finditer(pattern,part));assert len(matches)==1
        m=matches[0];old=m.group(0);name,at=m.group(1),m.group(2)
        new='  control_full:u64 = call(work,'+at+') {"function":"cap_word"}\n'
        new+='  control_mask:u64 = const() {"value":4294967295}\n'
        new+='  '+name+':u64 = bit.and(control_full,control_mask)'
        source=source[:begin]+part.replace(old,new,1)+source[end:]
    elif label=='missing-nul-accepted':
        begin=source.index('fn cap_string_size(');end=source.index('\nfn cap_save_string(',begin)
        part=source[begin:end]
        old=re.search(r'block missing\(\)\n  (\w+):u64 = const\(\) \{"value":0\}',part)
        assert old is not None
        altered=old.group(0).replace('{"value":0}','{"value":1}')
        source=source[:begin]+part.replace(old.group(0),altered,1)+source[end:]
    else:raise ValueError(label)
    raw=source.encode();assert raw!=support.author.SOURCE.read_bytes()
    path=output/'altered.hepta';path.write_bytes(raw)
    records=[];payloads=[]
    for i in range(2):
        p=subprocess.run([built['compiler']['path']],input=raw,capture_output=True,env={'PATH':''},timeout=90)
        record=dict(argv=[built['compiler']['path']],environment={'PATH':''},exit_code=p.returncode)
        for stream in ('stdout','stderr'):
            f=output/f'compile-{i}.{stream}';f.write_bytes(getattr(p,stream));record[stream]=identity(f)
        records.append(record);assert p.returncode==0 and p.stdout.startswith(b'\x7fELF')
        payloads.append(p.stdout)
    assert payloads[0]==payloads[1]
    obj=output/'altered.o';obj.write_bytes(payloads[0])
    inspected=support.contract.inspect_object(payloads[0],imports=support.IMPORTS,exports=support.EXPORTS)
    return dict(label=label,source=identity(path),object=identity(obj),compiles=records,contract=inspected)


class GuardRegion:
    def __init__(self,data,edge):
        self.data=bytes(data);self.page=4096
        self.rounded=(len(data)+4095)//4096*4096
        self.total=self.rounded+8192
        libc=C.CDLL(None);libc.mmap.argtypes=[C.c_void_p,C.c_size_t,C.c_int,C.c_int,C.c_int,C.c_long]
        libc.mmap.restype=C.c_void_p;libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
        self.base=libc.mmap(None,self.total,3,0x22,-1,0)
        assert self.base not in (None,C.c_void_p(-1).value)
        resident=self.base+4096
        C.memset(resident,0x5a,self.rounded)
        self.address=resident+(self.rounded-len(data) if edge=='end' else 0)
        C.memmove(self.address,self.data,len(self.data))
        assert libc.mprotect(self.base,4096,0)==0
        assert libc.mprotect(resident+self.rounded,4096,0)==0
        self.before=self.padding()
    def read(self):return C.string_at(self.address,len(self.data))
    def padding(self):
        resident=self.base+4096;before=self.address-resident
        after=resident+self.rounded-self.address-len(self.data)
        return [C.string_at(resident,before),C.string_at(self.address+len(self.data),after)]
    def observe(self):
        after=self.padding();assert after==self.before
        return dict(root_address=self.address,root_bytes=len(self.data),
            inaccessible_ranges=[[self.base,self.base+4096],[self.base+4096+self.rounded,self.base+self.total]],
            mprotect_return_values=[0,0],padding_before=[v.hex() for v in self.before],
            padding_after=[v.hex() for v in after],inaccessible_byte_values_observed=False)

def protected_campaign(output,graph,rows,store):
    output.mkdir();receipts=[]
    selected=[next(r for r in rows if r['name']==name) for name in
              ('ordinary-two-arguments-one-environment','vector-cross-page-1')]
    for index,case in enumerate(selected):
        path=output/f'positive-{index}.json';pid=os.fork()
        if pid==0:
            try:
                harness=Harness(graph)
                roots=[GuardRegion(case[k],'end' if index==0 else 'start') for k in ('raw','owners','before')]
                pages={a:Buffer(v,6100+i) for i,(a,v) in enumerate(sorted(case['pages'].items()))}
                harness.library.capture_transport_reset(0,0)
                for address,b in pages.items():
                    assert harness.library.capture_transport_add(address,b.address,len(b.data))==0
                status=harness.fn(*[v for b in roots for v in (b.address,len(b.data))])
                after=[b.read() for b in roots]
                size=harness.library.capture_transport_bytes()
                trace=C.string_at(harness.library.capture_transport_trace(),size)
                observed_pages={a:b.read() for a,b in pages.items()}
                result=dict(status=status,roots=[v.hex() for v in after],trace=trace.hex(),
                    pages={str(a):v.hex() for a,v in observed_pages.items()},regions=[b.observe() for b in roots])
                expected=reference.oracle(case['raw'],case['owners'],case['before'],case['pages'])
                assert status==expected['status'] and after==[case['raw'],case['owners'],expected['output']]
                assert trace==expected['transport_trace'] and observed_pages==case['pages']
                path.write_text(json.dumps(result,sort_keys=True)+'\n');os._exit(0)
            except BaseException as error:
                path.write_text(json.dumps(dict(status='FAIL',error=repr(error)),sort_keys=True)+'\n');os._exit(97)
        waited,status=os.waitpid(pid,0)
        assert waited==pid and os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,(index,status)
        result=json.loads(path.read_bytes())
        receipts.append(dict(name=case['name'],edge='end' if index==0 else 'start',child_exit_code=0,
            observation=identity(path),input=store.case(case),output_roots_saved=True,
            guard_protection_reexecuted_on_replay=False))
    for index,lengths in enumerate(((159,65600,8768),(160,65599,8768))):
        path=output/f'early-{index}.json';pid=os.fork()
        if pid==0:
            try:
                libc=C.CDLL(None);libc.mmap.argtypes=[C.c_void_p,C.c_size_t,C.c_int,C.c_int,C.c_int,C.c_long]
                libc.mmap.restype=C.c_void_p
                areas=[libc.mmap(None,(n+4095)//4096*4096,0,0x22,-1,0) for n in lengths]
                assert all(a not in (None,C.c_void_p(-1).value) for a in areas)
                lib,fn=load_library(graph['library']['path'])
                result=fn(*[v for a,n in zip(areas,lengths,strict=True) for v in (a,n)])
                assert result==((-22)&reference.MASK)
                path.write_text(json.dumps(dict(status=result,lengths=list(lengths),all_roots_prot_none=True))+'\n')
                os._exit(0)
            except BaseException as error:
                path.write_text(json.dumps(dict(status='FAIL',error=repr(error)))+'\n');os._exit(97)
        waited,status=os.waitpid(pid,0)
        assert waited==pid and os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,(index,status)
        receipts.append(dict(name='inaccessible-invalid-shape-'+str(index),child_exit_code=0,
            observation=identity(path),output_roots_saved=False,semantic_root_replay_claimed=False,
            guard_protection_reexecuted_on_replay=False))
    return receipts


def imported_sources():
    paths=set()
    for module in list(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if isinstance(name,str):
            candidate=Path(name).resolve()
            if candidate.is_relative_to(ROOT) and candidate.suffix=='.py' and candidate.is_file():
                paths.add(candidate)
    return paths

def run(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        default_runtime_adopted=False,guest_executions=0,privileged_transfer_successes=0,
        host_positive_transport='C-double',independent_capture_oracle=True,
        planner_oracle='same-original-provider-oracle',full_linux_acceptance='HOLD')
    try:
        built=json.loads(args.build_report.read_bytes());support.verify(built)
        report['build_report']=identity(args.build_report)
        vectors=vector_setup(args.vector_build_report)
        report['vector_build_report']=identity(args.vector_build_report)
        cases=reference.cases()
        expectations=[reference.oracle(row['raw'],row['owners'],row['before'],row['pages'],
            mode=row['mode'],trigger=row['trigger']) for row in cases]
        paths=set(support.source_paths())|set(vectors[0].source_paths())|imported_sources()|{
            Path(__file__).resolve(),Path(reference.__file__).resolve()}
        report['source_inputs']={str(p):identity(p) for p in sorted(paths)}
        for name,row in report['source_inputs'].items():
            destination=output/'inputs'/Path(name).relative_to(ROOT);destination.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];destination.write_bytes(raw)
        report['host_graph']=control_graph(output/'host-graph',built)
        store=Store(output);harness=Harness(report['host_graph'])
        counts=collections.Counter();consumers=0;transport_calls=0;root_bytes=0
        calls_path=output/'calls.jsonl.gz';consumer_path=output/'consumers.jsonl.gz'
        with gzip.open(calls_path,'wt') as trace,gzip.open(consumer_path,'wt') as consumer_trace:
            for index,case in enumerate(cases):
                expected=expectations[index]
                actual=harness.invoke(case)
                row=dict(index=index,input=store.case(case),observation=store.observation(actual),
                    expected_status=expected['status'],expected_output_sha256=sha(expected['output']),
                    expected_trace_sha256=sha(expected['transport_trace']))
                trace.write(json.dumps(row,sort_keys=True)+'\n');trace.flush()
                assert_observation(case,expected,actual)
                if expected['status']==0:
                    consumed=consume_vectors(actual['roots'][2],index,vectors,store)
                    consumer_trace.write(json.dumps(dict(index=index,case=case['name'],observation=consumed),
                                                   sort_keys=True)+'\n')
                    consumers+=1
                counts[expected['signed_status']]+=1;transport_calls+=expected['transfer_calls']
                root_bytes+=sum(len(v) for v in actual['roots'])+sum(len(v) for v in actual['pages'].values())
        report.update(main_calls=len(cases),main_statuses={str(k):v for k,v in sorted(counts.items())},
            real_vector_consumer_calls=consumers,controlled_transport_calls=transport_calls,
            complete_root_bytes_compared=root_bytes,
            calls=identity(calls_path),consumers=identity(consumer_path))
        report['loaded_host_text']=loaded_text(harness.library,harness.fn,report['host_graph']['library']['path'])
        report['loaded_vector_text']=loaded_text(vectors[3],vectors[4],
            vectors[2]['shared_library']['path'],vectors[0].EXPORT)
        report['real_graph_refusals'],report['loaded_real_graph_text']=production_refusals(built,cases,store)
        report['protected_calls']=protected_campaign(output/'protected',report['host_graph'],cases,store)
        report['planner_status_controls']=planner_status_controls(output/'planner-status-controls',built,
            next(row for row in cases if row['name']=='ordinary-two-arguments-one-environment'),store)
        controls=[]
        selected={
            'truncate-vector-address':'full-width-argv-'+hex((1<<32)+reference.DATA+64),
            'missing-nul-accepted':'unterminated-through-capacity'}
        for label,name in selected.items():
            changed=compile_mutation(output/'altered'/label,built,label)
            graph=control_graph(output/'altered'/label/'host',built,changed['object']['path'])
            trial=Harness(graph);case=next(row for row in cases if row['name']==name)
            expected=reference.oracle(case['raw'],case['owners'],case['before'],case['pages'])
            actual=trial.invoke(case)
            rejected=False
            try:assert_observation(case,expected,actual)
            except AssertionError:rejected=True
            row=dict(label=label,implementation=changed,graph=graph,input=store.case(case),
                observation=store.observation(actual),expected_status=expected['status'],rejected=rejected,
                loaded_text=loaded_text(trial.library,trial.fn,graph['library']['path']))
            controls.append(row);assert rejected,label
        report['altered_implementations']=controls
        report['root_payloads']=store.entries
        report.update(status='PASS',altered_implementations_rejected=len(controls),
            real_graph_entry_calls=5,real_host_interrupt_flag_refusals=1,
            protected_full_root_calls=2,protected_early_refusal_calls=2,
            malformed_planner_status_calls=8,
            total_hia_public_calls=len(cases)+consumers+5+4+len(controls)+8,
            snapshot_manifest_complete=True)
        for name,row in report['source_inputs'].items():assert identity(name)==row
        assert imported_sources()<=paths,'A repository dependency was imported after the source freeze'
        report['all_loaded_repository_oracles_snapshotted_before_subject_calls']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        write_json(output/'report.json',report)
    return report



def planner_status_controls(output,built,case,store):
    output.mkdir()
    source_text=r'''
#include <stdint.h>
static uint64_t value,plans,copies;
void planner_control_reset(uint64_t next) { value=next;plans=0;copies=0; }
uint64_t planner_control_plans(void) { return plans; }
uint64_t planner_control_copies(void) { return copies; }
uint64_t native_disk_init_usercopy_plan(const void *q,uint64_t qn,const void *o,uint64_t on,void *p,uint64_t pn) {
    (void)q;(void)qn;(void)o;(void)on;(void)p;(void)pn;plans++;return value;
}
uint64_t native_disk_init_usercopy(const void *p,uint64_t pn,const void *o,uint64_t on,void *s,uint64_t sn) {
    (void)p;(void)pn;(void)o;(void)on;(void)s;(void)sn;copies++;return (uint64_t)-5;
}
'''
    source=output/'planner-control.c';source.write_text(source_text);obj=output/'planner-control.o'
    compiler=Path(shutil.which('gcc')).resolve();linker=Path(shutil.which('ld')).resolve()
    compiled=command(output,'compile',[compiler,'-std=c11','-O2','-fPIC','-ffreestanding','-fno-builtin',
                     '-fno-stack-protector','-c',source,'-o',obj])
    paths=[Path(built['caller']['object']['path']),obj];hashes=[sha(p.read_bytes()) for p in paths]
    library_path=output/'planner-controls.so'
    with support.retained.sealed_objects(paths,hashes) as sealed:
        linked=command(output,'link',[linker,'-shared','-Bsymbolic','--no-undefined','-z','noexecstack',
            '-o',library_path,*sealed['paths']],pass_fds=sealed['descriptors'])
        support.retained.verify_originals(paths,sealed['payloads'])
        seal=dict(object_sha256=hashes,seals=sealed['seals'],immutable_memfd_inputs=True)
    lib,fn=load_library(library_path)
    lib.planner_control_reset.argtypes=[C.c_uint64];lib.planner_control_reset.restype=None
    for name in ('planner_control_plans','planner_control_copies'):
        getattr(lib,name).argtypes=[];getattr(lib,name).restype=C.c_uint64
    rows=[]
    for supplied in (1,8,4096,(1<<63)-1,reference.MASK-13,reference.MASK-4,reference.MASK-21,reference.MASK-15):
        roots=[Buffer(case[k],7100+i) for i,k in enumerate(('raw','owners','before'))]
        lib.planner_control_reset(supplied)
        status=fn(*[v for b in roots for v in (b.address,len(b.data))])
        after=[b.read() for b in roots]
        wanted=supplied if supplied>>63 else (-5)&reference.MASK
        expected=bytearray(reference.OUTPUT_BYTES)
        expected[128:288]=case['raw'];reference.put(expected,80,4096)
        reference.put(expected,112,reference.get(case['owners'],272))
        expected[4416:4480]=reference.ownership.request(0,0,0)
        row=dict(supplied_status=supplied,status=status,expected_status=wanted,
            input=store.case(case),after=[store.put(v) for v in after],
            planner_calls=lib.planner_control_plans(),transport_calls=lib.planner_control_copies(),
            guards=[dict(expected=b.guard.hex(),full=store.put(b.full())) for b in roots])
        rows.append(row)
        assert status==wanted and after==[case['raw'],case['owners'],bytes(expected)]
        assert row['planner_calls']==1 and row['transport_calls']==0
        for b,value in zip(roots,after,strict=True):assert b.full()==b.guard+value+b.guard
    return dict(source=identity(source),object=identity(obj),compiler=identity(compiler),linker=identity(linker),
        compile=compiled,link=linked,object_paths=list(map(str,paths)),object_sha256=hashes,sealed_inputs=seal,
        library=identity(library_path),provider_class='C-planner-and-transfer-refusal-controls',calls=rows,
        caller_binding=support.contract.linked_binding(paths[0].read_bytes(),library_path,
            imports=support.IMPORTS,exports=support.EXPORTS),
        loaded_text=loaded_text(lib,fn,library_path))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path,required=True)
    parser.add_argument('--vector-build-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=run(args.output,args)
    print(json.dumps(dict(status=report['status'],main_calls=report['main_calls'],
        vector_consumer_calls=report['real_vector_consumer_calls'],
        real_graph_refusals=report['real_graph_entry_calls'],protected_calls=len(report['protected_calls']),
        planner_status_controls=report['malformed_planner_status_calls'],
        altered_implementations_rejected=report['altered_implementations_rejected'],
        total_hia_public_calls=report['total_hia_public_calls'],guest_executions=0,
        privileged_transfer_successes=0,report=str(args.output/'report.json')),sort_keys=True))

if __name__=='__main__':
    main()
