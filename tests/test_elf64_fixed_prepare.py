#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native host qualification of the fixed ELF page preparation owner.

Inputs are independently authored after native compilation. The oracle checks
all work bytes, including scratch and unpublished pages. Host process address
observations do not claim guest physical mappings or CPU entry.
"""
from __future__ import annotations
from pathlib import Path
import argparse
import ctypes as C,gzip,json,secrets,struct,sys,time
if sys.flags.optimize:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')
PACKAGE_ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(PACKAGE_ROOT/'tests'),str(PACKAGE_ROOT/'tools')]
import disk_init_prepare_build_support as build
import test_elf64_load_segments as admission
CODE,DATA,STACK=0x40000000,0x40004000,0x40002000
MASK=(1<<64)-1
REQUEST=struct.pack('<4Q',1,CODE,DATA,STACK)
WORK=98304

def authored(*,code_bytes=512,data_bytes=3073,total=None,entry=None,phoff=64,phnum=2,kind=2,code_at=0,data_at=4096,code_va=CODE,data_va=DATA,data_mem=16384,data_flags=6,align=4096):
    size=max(phoff+phnum*56,code_at+code_bytes,data_at+data_bytes,data_at)
    if total is not None:size=max(size,total)
    raw=bytearray(secrets.token_bytes(size));raw[:64]=bytes(64)
    raw[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
    entry=code_va+min(256,code_bytes-1) if entry is None else entry
    struct.pack_into('<HHIQQQIHHHHHH',raw,16,kind,62,1,entry,phoff,0,0,64,56,phnum,0,0,0)
    struct.pack_into('<IIQQQQQQ',raw,phoff,1,5,code_at,code_va,code_va,code_bytes,4096,align)
    if phnum>1:struct.pack_into('<IIQQQQQQ',raw,phoff+56,1,data_flags,data_at,data_va,data_va,data_bytes,data_mem,align)
    if phnum>2:struct.pack_into('<IIQQQQQQ',raw,phoff+112,4,0,0,0,0,0,0,0)
    return bytes(raw)

def reference(image,request,work):
    out=bytearray(work)
    def result(code):return code&MASK,bytes(out)
    def word(at,value):struct.pack_into('<Q',out,at,value)
    if len(request)!=32 or len(work)!=WORK:return result(-22)
    if any(work[:128]):return result(-16)
    if request!=REQUEST:return result(-22)
    if len(image)>65536:return result(-27)
    word(576,len(image));word(584,1)
    status=admission.reference(image);word(592,status)
    if status:return result(-8)
    entry,phoff=struct.unpack_from('<QQ',image,24)
    phent,phnum=struct.unpack_from('<HH',image,54)
    out[128:160]=struct.pack('<4Q',entry,phoff,phent,phnum);word(584,2)
    if (phoff,phent,phnum)!=(64,56,2):return result(-8)
    c=struct.unpack_from('<IIQQQQQQ',image,64);d=struct.unpack_from('<IIQQQQQQ',image,120)
    if not (struct.unpack_from('<H',image,16)[0]==2 and c[0:3]==(1,5,0) and c[3]==CODE and c[6]==4096 and 176<=c[5]<=4096 and d[0:3]==(1,6,4096) and d[3]==DATA and d[6]==16384 and d[5]<=16384 and CODE<=entry<CODE+c[5]):return result(-8)
    word(616,entry);word(624,CODE+64)
    plans=[struct.pack('<5Q',0,c[5],4096,0,0)]+[struct.pack('<5Q',4096,d[5],16384,0,i) for i in range(4)]
    out[224:240]=struct.pack('<2Q',1,3);out[240:440]=b''.join(plans)
    out[440:520]=(b'\xa5'+bytes(15))*5
    out[520:560]=struct.pack('<5Q',STACK,entry,CODE+64,56,2)
    out[560:576]=struct.pack('<2Q',STACK+3968,128)
    word(584,6);word(592,0);word(600,5);word(608,5)
    out[4096:8192]=image[:c[5]]+bytes(4096-c[5])
    out[8192:24576]=image[4096:4096+d[5]]+bytes(16384-d[5])
    out[24576:28672]=bytes(4096)
    out[24576+3968:28672]=struct.pack('<16Q',0,0,0,3,CODE+64,4,56,5,2,6,4096,9,entry,0,0,0)
    word(28672,len(image));out[28680:28720]=plans[-1];out[28720:28720+len(image)]=image
    out[:128]=struct.pack('<16Q',int.from_bytes(b'HELF0001','little'),1,entry,STACK+3968,CODE+64,56,2,len(image),CODE,4096,4096,DATA,8192,16384,STACK,24576)
    return result(0)

def fresh_work():
    unit=secrets.token_bytes(32);data=bytearray(unit*(WORK//32));data[:128]=bytes(128);return bytes(data)

def cases():
    rows=[]
    def add(label,image,request=REQUEST,work=None):rows.append((label,image,request,fresh_work() if work is None else work))
    for code_bytes in (176,257,4096):
        for data_bytes in (0,1,4095,4096,4097,8192,12288,16383,16384):
            add(f'accepted-code{code_bytes}-data{data_bytes}',authored(code_bytes=code_bytes,data_bytes=data_bytes))
    add('accepted-largest-file-with-unused-tail',authored(total=65536))
    add('accepted-entry-first-file-byte',authored(entry=CODE))
    add('accepted-entry-last-file-byte',authored(entry=CODE+511))
    add('accepted-alignment-one',authored(align=1))
    add('accepted-alignment-zero',authored(align=0))
    base=authored()
    for name,data in [('empty',b''),('short-header',base[:63]),('bad-magic',b'\0'+base[1:]),('unsupported-class',base[:4]+b'\x01'+base[5:]),('unsupported-machine',base[:18]+struct.pack('<H',183)+base[20:])]:add('elf-refused-'+name,data)
    for name,params in [('dynamic-kind',dict(kind=3)),('one-program-header',dict(phnum=1)),('three-program-headers',dict(phnum=3)),('different-phoff',dict(phoff=128)),('phdr-not-file-backed',dict(code_bytes=175)),('data-mem8KiB',dict(data_mem=8192)),('data-mem32KiB',dict(data_mem=32768)),('data-readonly',dict(data_flags=4)),('different-code-offset',dict(code_at=4096,data_at=8192)),('different-data-offset',dict(data_at=8192)),('different-user-virtual-layout',dict(code_va=CODE+0x10000,data_va=DATA+0x10000))]:
        image=authored(**params);assert admission.reference(image)==0,(name,admission.reference(image));add('layout-refused-'+name,image)
    for offset in (512,4095):add('elf-refused-entry-outside-file-'+str(offset),authored(entry=CODE+offset))
    for length in (0,31,33):add('request-shape-'+str(length),base,(REQUEST+b'x')[:length])
    for length in (0,WORK-1,WORK+1):add('work-shape-'+str(length),base,work=(fresh_work()+b'x')[:length])
    for index in range(4):
        q=bytearray(REQUEST);struct.pack_into('<Q',q,index*8,struct.unpack_from('<Q',q,index*8)[0]+1)
        add('request-policy-'+str(index),base,bytes(q))
    for index in (0,127):
        w=bytearray(fresh_work());w[index]=1;add('already-published-'+str(index),base,work=bytes(w))
    add('file-too-large',authored(total=65537))
    return rows

class Root:
    def __init__(self,payload):
        self.before=secrets.token_bytes(32)+payload+secrets.token_bytes(32)
        self.owner=C.create_string_buffer(self.before,len(self.before));self.allocation=C.addressof(self.owner)
        self.address=self.allocation+32;self.length=len(payload)
    def payload(self):return self.owner.raw[32:-32]
    def record(self):
        raw=self.owner.raw;assert raw[:32]==self.before[:32] and raw[-32:]==self.before[-32:]
        return dict(allocation_address=self.allocation,payload_address=self.address,payload_bytes=self.length,allocation_bytes=len(raw),before_hex=self.before.hex(),after_hex=raw.hex())

def invoke(fn,label,image,request,work):
    roots=[Root(data) for data in (image,request,work)]
    intervals=sorted((r.allocation,r.allocation+len(r.before)) for r in roots)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    expected,wanted=reference(image,request,work)
    args=[v for r in roots for v in (r.address,r.length)];actual=fn(*args)
    assert actual==expected,(label,actual,expected)
    assert roots[0].payload()==image and roots[1].payload()==request
    changed=roots[2].payload();assert changed==wanted,(label,'complete work differs',next(i for i,(a,b) in enumerate(zip(changed,wanted)) if a!=b))
    return dict(label=label,actual=actual,expected=expected,abi_arguments=args,roots=[r.record() for r in roots],complete_work_bytes_compared=len(changed),receipt_hex=changed[:128].hex()),changed

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler',type=Path,required=True)
    parser.add_argument('--views-compiler-dir',type=Path,required=True)
    parser.add_argument('--disjoint-compiler-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.elf64-fixed-prepare-host.v1',status='FAIL',native_calls=0,accepted_calls=0,refusal_calls=0,reuse_refusals=0,complete_work_bytes_compared=0,case_results=[],physical_page_mapping_claimed=False,cpl3_entry_claimed=False)
    try:
        native=build.build_prepare(output/'native',args);shared=Path(native['graph']['linked']['path'])
        library=C.CDLL(str(shared));fn=getattr(library,build.EXPORT);fn.argtypes=[C.c_void_p,C.c_size_t]*3;fn.restype=C.c_uint64
        parsed=build.object_elf(shared.read_bytes());text=parsed['sections']['.text']
        base=C.cast(fn,C.c_void_p).value-parsed['symbols'][build.EXPORT]['value']
        loaded=lambda:C.string_at(base+text['address'],text['size'])
        assert loaded()==text['data'];frozen=time.monotonic_ns()
        report.update(native=native,source_inputs=native['source_inputs'],abi=build.load_abi(),shared=build.identity(shared),loaded_text=dict(address=base+text['address'],bytes=text['size'],sha256=build.sha(loaded())),native_frozen_monotonic_ns=frozen,fixtures_authored_after_native_freeze=True)
        build.write_json(output/'report.json',report)
        with gzip.open(output/'calls.jsonl.gz','wt',encoding='utf-8') as trace:
            for label,image,request,work in cases():
                row,after=invoke(fn,label,image,request,work);trace.write(json.dumps(row,sort_keys=True)+'\n')
                report['native_calls']+=1;report['complete_work_bytes_compared']+=len(work)
                report['case_results'].append(dict(label=label,result=row['actual']))
                if row['actual']==0:
                    report['accepted_calls']+=1
                    replay,_=invoke(fn,label+'-reuse',image,request,after);trace.write(json.dumps(replay,sort_keys=True)+'\n')
                    assert replay['actual']==(-16&MASK)
                    report['native_calls']+=1;report['reuse_refusals']+=1;report['complete_work_bytes_compared']+=len(work)
                    report['case_results'].append(dict(label=replay['label'],result=replay['actual']))
                else:report['refusal_calls']+=1
        assert loaded()==text['data'] and build.identity(shared)==report['shared']
        build.verify_prepare(json.loads(json.dumps(native,sort_keys=True)))
        for p,row in native['source_inputs'].items():assert build.identity(p)==row
        for p,row in native['compiler_identities'].items():assert build.identity(row['path'])==row
        report.update(status='PASS',trace=build.identity(output/'calls.jsonl.gz'),complete_loaded_text_unchanged=True,every_source_reread=True,exact_prepared_page_bytes=report['accepted_calls']*24576,exact_final_receipt_bytes=report['accepted_calls']*128)
    except BaseException as error:report['error']=repr(error);raise
    finally:build.write_json(output/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_calls','accepted_calls','refusal_calls','reuse_refusals','complete_work_bytes_compared','exact_prepared_page_bytes','exact_final_receipt_bytes')}))

if __name__=='__main__':main()
