#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary functional qualification of the native disk-init memory owner.

Host metadata buffers are independently authored fixtures. They do not claim
actual physical firmware provenance; the separate runtime boots supply that.
"""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import secrets
import struct
import sys
import time

if sys.flags.optimize:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_memory_build_support as build

MASK=(1<<64)-1
WINDOW=(0x1000,0xa0000)
FIXED=((0x3ff000,0x40a000),(0x4ff000,0x501000),(0x7ff000,0xc01000))
MAGIC=int.from_bytes(b'HBMI0002','little')


class Refusal(Exception):
    def __init__(self,code):self.code=code


def require(condition,code):
    if not condition:raise Refusal(code)


def reference(low,extra,work):
    """Independent integer/interval oracle for two disjoint physical windows."""
    try:
        require(len(low)==1048576 and len(work)==16384,-22)
        require(not any(work[32:160]),-16)
        magic,info,base,end=struct.unpack('<4Q',work[:32])
        require(magic==0x2badb002 and base==0x100000 and base<end<=0x3ff000 and end%4096==0,-22)
        require(len(extra)==0x3ff000-end,-22)
        def low_span(at,size):return WINDOW[0]<=at<=WINDOW[1] and 0<size<=WINDOW[1]-at
        def high_span(at,size):return end<=at<=0x3ff000 and 0<size<=0x3ff000-at
        def selected(at,size):
            if low_span(at,size):return low,at
            require(high_span(at,size),-95);return extra,at-end
        def u32(at):return struct.unpack_from('<I',low,at)[0]
        require(low_span(info,116) and info%4==0,-95)
        flags=u32(info);require(flags&64 and not flags&~0x24f,-95)
        count,table=u32(info+44),u32(info+48)
        require(0<count<=3584,-7);require(low_span(table,count),-95)
        metadata=[(info,116),(table,count)];modules=[]
        rows=[];at=table;stop=table+count
        while at<stop:
            require(stop-at>=4,-22);width=u32(at)
            require(width in (20,24) and at+4+width<=stop and len(rows)<128,-22)
            first,size,kind=struct.unpack_from('<QQI',low,at+4)
            attr=u32(at+24) if width==24 else 1
            rows.append((first,size,kind,attr));at+=width+4
        require(at==stop and rows,-22)
        def admit(first,last):
            require(all(size>0 and start+size<=MASK for start,size,_,_ in rows),-22)
            usable=[]
            for start,size,kind,attr in rows:
                if not attr&1:continue
                if kind==1 and not attr&2:usable.append((start,start+size))
                else:require(not (start<last and first<start+size),-12)
            cursor=first
            for left,right in sorted(usable):
                if left>cursor:break
                cursor=max(cursor,right)
                if cursor>=last:break
            require(cursor>=last,-12)
        if end<0x3ff000:admit(end,0x3ff000)
        def string(at):
            data,offset=selected(at,1)
            boundary=WINDOW[1] if low_span(at,1) else len(extra)
            stop=min(offset+4096,boundary);zero=data.find(b'\0',offset,stop)
            require(zero>=offset,-95);metadata.append((at,zero-offset+1))
        for bit,field in ((4,16),(512,64)):
            if flags&bit:string(u32(info+field))
        if flags&8:
            n,mt=u32(info+20),u32(info+24);require(n<=64,-7)
            if n:
                data,offset=selected(mt,n*16);metadata.append((mt,n*16))
                for i in range(n):
                    first,last,text,reserved=struct.unpack_from('<4I',data,offset+i*16)
                    require(first<last and reserved==0,-22)
                    modules.append((first,last))
                    if text:string(text)
        for at,size in metadata:admit(at//4096*4096,(at+size+4095)//4096*4096)
        for first,last in ((base,end),*FIXED):
            admit(first,last)
            require(all(last<=left or right<=first for left,right in [(0,1048576),*modules]),-16)
        receipt=struct.pack('<16Q',MAGIC,2,len(rows),len(modules),info,table,count,flags,
                            base,end,*[v for pair in FIXED for v in pair])
        canonical=b''.join(struct.pack('<QQII',*row) for row in rows)
        return 0,receipt,canonical
    except Refusal as error:return error.code&MASK,None,None


def legacy_fixture(*,rows=None,extended=False,modules=(),flags=64,info=0x1000,map_at=0x2000,
            kernel_end=0x300000,command=None,loader=None):
    low=bytearray(1048576)
    rows=rows if rows is not None else [(0,0xa0000,1,1),(0x100000,0x7f00000,1,1)]
    raw=b''.join(struct.pack('<IQQI',24 if extended else 20,*row[:3])+
                 (struct.pack('<I',row[3]) if extended else b'') for row in rows)
    low[map_at:map_at+len(raw)]=raw
    struct.pack_into('<I',low,info,flags|(8 if modules else 0)|(4 if command is not None else 0)|(512 if loader is not None else 0))
    struct.pack_into('<II',low,info+44,len(raw),map_at)
    strings=0x5000
    if command is not None:
        struct.pack_into('<I',low,info+16,strings);low[strings:strings+len(command)+1]=command+b'\0';strings+=len(command)+16
    if loader is not None:
        struct.pack_into('<I',low,info+64,strings);low[strings:strings+len(loader)+1]=loader+b'\0';strings+=len(loader)+16
    if modules:
        struct.pack_into('<II',low,info+20,len(modules),0x3000)
        for i,(first,last,text) in enumerate(modules):
            pointer=0 if text is None else strings
            struct.pack_into('<4I',low,0x3000+i*16,first,last,pointer,0)
            if text is not None:
                low[strings:strings+len(text)+1]=text+b'\0';strings+=len(text)+16
    req=struct.pack('<4Q',0x2badb002,info,0x100000,kernel_end)
    work=bytearray(bytes(range(256))*48);work[:128]=bytes(128)
    return req,bytes(low),bytes(work)


def legacy_cases():
    result=[]
    def add(name,**kwargs):result.append((name,*legacy_fixture(**kwargs)))
    add('legacy-map')
    add('extended-map',extended=True)
    add('unordered-fragments',extended=True,rows=[(0x800000,0x7800000,1,1),(0,0xa0000,1,1),(0x100000,0x400000,1,1),(0x400000,0x400000,1,1)])
    add('disabled-exclusion',extended=True,rows=[(0,0x8000000,1,1),(0x400000,4096,2,0)])
    add('metadata-at-window-end',info=0xa0000-116)
    add('minimum-kernel-pages',kernel_end=0x101000)
    add('kernel-at-dma-boundary',kernel_end=0x3ff000)
    add('one-safe-module',modules=[(0x1000000,0x1000100,b'initrd=ordinary')])
    add('safe-module-boundary',modules=[(0x40a000,0x4ff000,None)])
    add('overlapping-protected-modules',modules=[(0x1000000,0x1001000,b'one'),(0x1000800,0x1002000,b'two')])
    add('maximum-module-table',modules=[(0x1000000+i*4096,0x1000000+i*4096+128,str(i).encode()) for i in range(64)])
    add('optional-loader-strings',command=b'disk-init=1 '+secrets.token_hex(16).encode(),loader=b'host fixture')
    add('maximum-string',command=b'x'*4095)
    add('maximum-map-rows',extended=True,rows=[(0,0x8000000,1,1)]*128)
    add('zero-module-count',flags=64|8)
    base=legacy_fixture()
    def word(name,which,at,value,fmt='<I'):
        data=list(base);raw=bytearray(data[which]);struct.pack_into(fmt,raw,at,value);data[which]=bytes(raw);result.append((name,*data))
    for i,lengths in enumerate(((31,33),(1048575,1048577),(12287,12289))):
        for n in lengths:
            data=list(base);data[i]=(data[i]+b'x')[:n];result.append((f'root-{i}-length-{n}',*data))
    for at in (0,127):
        data=list(base);work=bytearray(data[2]);work[at]=1;data[2]=bytes(work);result.append((f'busy-receipt-{at}',*data))
    word('wrong-magic',0,0,0,'<Q')
    word('wrong-kernel-start',0,16,0x101000,'<Q')
    word('kernel-not-aligned',0,24,0x300001,'<Q')
    word('kernel-over-dma-reservation',0,24,0x400000,'<Q')
    word('empty-kernel',0,24,0x100000,'<Q')
    word('info-below-supported-window',0,8,0xffc,'<Q')
    word('info-crosses-window-end',0,8,0xa0000-112,'<Q')
    word('info-not-aligned',0,8,0x1001,'<Q')
    word('mmap-flag-required',1,0x1000,0)
    for bit in (5,7,12):word(f'unsupported-handoff-flag-{bit}',1,0x1000,64|(1<<bit))
    word('empty-map',1,0x1000+44,0)
    word('map-too-large',1,0x1000+44,3585)
    word('map-crosses-window-end',1,0x1000+48,0xa0000-24)
    word('incomplete-map-record',1,0x1000+44,47)
    add('too-many-map-rows',rows=[(0,0x8000000,1,1)]*129)
    data=list(legacy_fixture(modules=[(0x1000000,0x1001000,None)]))
    for label,at,value in [('too-many-modules',0x1000+20,65),('module-table-outside-window',0x1000+24,0xa0000),('empty-module',0x3000+4,0x1000000),('module-reserved-word',0x3000+12,1),('module-string-outside-window',0x3000+8,0xa0000)]:
        changed=list(data);raw=bytearray(changed[1]);struct.pack_into('<I',raw,at,value);changed[1]=bytes(raw);result.append((label,*changed))
    data=list(legacy_fixture(command=b'x'*4095));raw=bytearray(data[1]);raw[0x5000+4095]=120;data[1]=bytes(raw);result.append(('unterminated-bounded-string',*data))
    add('snapshot-beyond-8mib',rows=[(0,0x800000,1,1)])
    add('kernel-coverage-gap',rows=[(0,0x180000,1,1),(0x181000,0x8000000-0x181000,1,1)])
    for name,first,last in [('dma',*FIXED[0]),('context',*FIXED[1]),('snapshot',*FIXED[2])]:
        for side,at in [('left',first),('right',last-1)]:
            add(f'{name}-{side}-guard-reserved',extended=True,rows=[(0,0x8000000,1,1),(at,1,2,1)])
    add('nonvolatile-memory-excluded',extended=True,rows=[(0,0x8000000,1,1),(0x800000,4096,1,3)])
    for name,at in [('kernel',0x200000),('dma-guard',0x3fffff),('context-guard',0x4fffff),('snapshot-guard',0xc00000)]:
        add('module-collision-'+name,modules=[(at,at+1,b'retained')])
    add('zero-length-map-record',rows=[(0,0x8000000,1,1),(0xf0000000,0,2,1)])
    add('overflow-map-record',rows=[(0,0x8000000,1,1),(MASK,2,2,1)])
    return result


def convert(request,low,work):
    end=struct.unpack_from('<Q',request,24)[0]
    extra=bytes(max(0,0x3ff000-end))
    return low,extra,request+work+b'\x57'*4064


def cases():
    result=[]
    for label,request,low,work in legacy_cases():
        if label.startswith('root-0-length-'):continue
        result.append(('low-'+label,*convert(request,low,work)))
    def high_case(name,*,modules=(),tables=False,texts=True):
        old=legacy_fixture(modules=modules,command=b'disk-init actual loader shape',loader=b'QEMU loader')
        low,extra,work=convert(*old);low=bytearray(low);extra=bytearray(extra)
        end=struct.unpack_from('<Q',work,24)[0];info=struct.unpack_from('<Q',work,8)[0]
        cursor=0
        positions=[info+16,info+64]
        if modules:positions += [0x3000+i*16+8 for i in range(len(modules))]
        if texts:
            for position in positions:
                pointer=struct.unpack_from('<I',low,position)[0]
                if not pointer:continue
                stop=low.index(0,pointer)+1;payload=bytes(low[pointer:stop])
                extra[cursor:cursor+len(payload)]=payload
                struct.pack_into('<I',low,position,end+cursor);cursor+=len(payload)+16
        if tables and modules:
            at=0x8000;extra[at:at+len(modules)*16]=low[0x3000:0x3000+len(modules)*16]
            struct.pack_into('<I',low,info+24,end+at)
        row=(name,bytes(low),bytes(extra),work);result.append(row);return row
    high_case('high-command-and-loader')
    high_case('high-module-table-and-strings',modules=[(0x1000000,0x1001000,b'one'),(0x1002000,0x1003000,b'two')],tables=True)
    high_case('low-module-table-high-strings',modules=[(0x1000000,0x1001000,b'module')])
    high_case('high-module-table-low-strings',modules=[(0x1000000,0x1001000,b'module')],tables=True,texts=False)
    high_case('high-maximum-module-table',modules=[(0x1000000+i*4096,0x1000000+i*4096+128,str(i).encode()) for i in range(64)],tables=True)
    base=convert(*legacy_fixture())
    def command_at(name,address,payload):
        low,extra,work=base;low=bytearray(low);extra=bytearray(extra)
        end=struct.unpack_from('<Q',work,24)[0]
        struct.pack_into('<I',low,0x1000,64|4);struct.pack_into('<I',low,0x1010,address)
        if payload is not None:
            offset=address-end;extra[offset:offset+len(payload)]=payload
        result.append((name,bytes(low),bytes(extra),work))
    command_at('high-last-byte-nul',0x3fefff,b'\0')
    command_at('high-maximum-string-at-window-end',0x3fe000,b'x'*4095+b'\0')
    command_at('high-unterminated-at-window-end',0x3fefff,b'x')
    command_at('high-unterminated-4096-bytes',0x300000,b'x'*4096)
    command_at('string-in-kernel-owned-image',0x2fffff,None)
    command_at('string-beyond-extra-window',0x3ff000,None)
    low,extra,work=convert(*legacy_fixture(modules=[(0x1000000,0x1001000,None)]))
    for label,address,payload in [('high-module-table-at-window-end',0x3feff0,struct.pack('<4I',0x1000000,0x1001000,0,0)),('high-module-table-crosses-window',0x3feff8,None)]:
        lo=bytearray(low);hi=bytearray(extra);struct.pack_into('<I',lo,0x1018,address)
        if payload is not None:hi[-16:]=payload
        result.append((label,bytes(lo),bytes(hi),work))
    for label,rows in [('extra-window-ram-gap',[(0,0x340000,1,1),(0x341000,0x8000000-0x341000,1,1)]),('extra-window-reserved-page',[(0,0x8000000,1,1),(0x340000,4096,2,1)]),('extra-window-nonvolatile-page',[(0,0x8000000,1,1),(0x340000,4096,1,3)])]:
        result.append((label,*convert(*legacy_fixture(rows=rows,extended=True,command=b'low text'))))
    for length in (len(base[1])-1,len(base[1])+1):
        changed=list(base);changed[1]=(changed[1]+b'x')[:length];result.append((f'extra-root-size-{length}',*changed))
    for length in (0,31,32,159):
        changed=list(base);changed[2]=changed[2][:length];result.append((f'work-prefix-short-{length}',*changed))
    low,extra,work=base;changed=bytearray(work);changed[32]=1
    result.append(('busy-before-extra-shape',low,b'',bytes(changed)))
    return result


class Root:
    def __init__(self,payload):
        self.before=secrets.token_bytes(32)+payload+secrets.token_bytes(32)
        self.owner=C.create_string_buffer(self.before,len(self.before))
        self.allocation=C.addressof(self.owner);self.address=self.allocation+32;self.length=len(payload)
    def payload(self):return self.owner.raw[32:-32]
    def record(self):
        raw=self.owner.raw;assert raw[:32]==self.before[:32] and raw[-32:]==self.before[-32:]
        return dict(allocation_address=self.allocation,payload_address=self.address,payload_bytes=self.length,
            allocation_bytes=len(raw),before_hex=self.before.hex(),after_hex=raw.hex())


def invoke(function,label,low,extra,work):
    roots=[Root(data) for data in (low,extra,work)]
    intervals=sorted((r.allocation,r.allocation+len(r.before)) for r in roots)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    expected,receipt,canonical=reference(low,extra,work)
    args=[v for root in roots for v in (root.address,root.length)]
    actual=function(*args)
    assert actual==expected,(label,actual,expected)
    assert roots[0].payload()==low and roots[1].payload()==extra
    changed=roots[2].payload();assert changed[:32]==work[:32]
    if actual==0:
        assert changed[32:160]==receipt
        assert changed[3800:3800+len(canonical)]==canonical
        assert changed[6896:6896+len(canonical)]==canonical
        module_count=struct.unpack_from('<Q',receipt,24)[0]
        mutable=[(32,160),(160,192+struct.unpack_from('<Q',receipt,48)[0]),(3776,3800),
            (3800,3800+len(canonical)),(6872,6896+len(canonical)),(9968,9984),
            (9984,9984+32+16*(module_count+1)),(11056,11072),(11088,11192)]
        metadata_count=struct.unpack_from('<Q',changed,11176)[0]
        mutable.append((11200,11200+16*metadata_count))
        permitted=bytearray(16384)
        for a,b in mutable:permitted[a:b]=b'\1'*(b-a)
        assert all(before==after or permitted[i] for i,(before,after) in enumerate(zip(work,changed)))
    elif len(work)==16384 and not any(work[32:160]):assert changed[32:160]==bytes(128)
    if len(low)!=1048576 or len(work)!=16384 or any(work[32:160]):assert changed==work
    if len(work)==16384:
        end=struct.unpack_from('<Q',work,24)[0]
        if end<=0x3ff000 and len(extra)!=0x3ff000-end:assert changed==work
    return dict(label=label,expected=expected,actual=actual,abi_arguments=args,
        request_prefix_hex=changed[:32].hex(),receipt_hex=changed[32:160].hex(),roots=[root.record() for root in roots],
        canonical_bytes=0 if canonical is None else len(canonical)),changed


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','views-compiler-dir','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();args.output=args.output.resolve();args.output.mkdir(parents=True,exist_ok=False)
    output=args.output
    report=dict(schema='heptakernel.disk-boot-memory-host.v2',status='FAIL',native_calls=0,
        accepted_calls=0,refusal_calls=0,replay_refusals=0,case_results=[],actual_loader_provenance=False,
        complete_raw_roots_guards_addresses=True,full_linux_acceptance='HOLD')
    try:
        native=build.build_memory(output/'native',args)
        library_path=Path(native['shared_library']['path']);library=C.CDLL(str(library_path))
        fn=getattr(library,build.MEMORY_EXPORT);fn.argtypes=[C.c_void_p,C.c_size_t]*3;fn.restype=C.c_uint64
        parsed=build.object_elf(library_path.read_bytes());text=parsed['sections']['.text']
        base=C.cast(fn,C.c_void_p).value-parsed['symbols'][build.MEMORY_EXPORT]['value']
        loaded=lambda:C.string_at(base+text['address'],text['size'])
        assert loaded()==text['data'];frozen=time.monotonic_ns()
        report.update(native=native,source_inputs=native['source_inputs'],native_frozen_monotonic_ns=frozen,
            loaded_text=dict(address=base+text['address'],bytes=text['size'],sha256=build.sha(loaded())),
            host_process_virtual_addresses_only=True)
        build.write_json(output/'report.json',report)
        with gzip.open(output/'calls.jsonl.gz','wt',encoding='utf-8',compresslevel=6) as trace:
            for label,low,extra,work in cases():
                row,after=invoke(fn,label,low,extra,work);trace.write(json.dumps(row,sort_keys=True)+'\n')
                report['native_calls']+=1;report['case_results'].append(dict(label=label,result=row['actual']))
                if row['actual']==0:
                    report['accepted_calls']+=1
                    replay,_=invoke(fn,label+'-receipt-reuse',low,extra,after)
                    assert replay['actual']==(-16&MASK);trace.write(json.dumps(replay,sort_keys=True)+'\n')
                    report['native_calls']+=1;report['replay_refusals']+=1
                    report['case_results'].append(dict(label=replay['label'],result=replay['actual']))
                else:report['refusal_calls']+=1
        assert loaded()==text['data'];build.verify_memory(native)
        assert build.identity(library_path)==native['shared_library']
        report.update(status='PASS',runtime_qualified=True,all_sources_reread=True,
            complete_loaded_text_unchanged=True,trace=build.identity(output/'calls.jsonl.gz'),
            exact_receipt_bytes=128*report['accepted_calls'],
            limitations=['host fixtures do not establish actual physical firmware provenance',
                         'loader supplies stable low metadata; entire extra window is E820-admitted before any high read',
                         'exclusive BSP static reservations; no generic allocator or release'])
    except BaseException as error:
        report['error']=repr(error);raise
    finally:build.write_json(output/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_calls','accepted_calls','refusal_calls','replay_refusals','exact_receipt_bytes')}))


if __name__=='__main__':main()
