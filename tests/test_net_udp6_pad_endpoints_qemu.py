#!/usr/bin/env python3
"""Actual e1000 RX direct/atomic/one-pad/two-pad UDP through dual FIFO."""
import argparse
import json
from pathlib import Path
import struct
import tempfile
import zlib
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6_find_hdr as find
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_exthdr_qemu as qemu
import test_net_udp6_owned_receive as owner
import test_net_udp6_endpoints as endpoint
import test_ipv6_atomic_udp_input as atomic
import test_net_udp6_atomic_endpoints_qemu as atom_qemu
import test_ipv6_padding_tlv as pad
import test_net_udp6_pad_endpoints as mixed

def derive():
    s=atom_qemu.derive()
    old=r"""
    cmpb $17,20(%rsi)
    je ep_atomic_offset_ready
    cmpb $44,20(%rsi)
    jne fail64
    cmpb $17,54(%rsi)
    jne fail64
    cmpb $0,55(%rsi)
    jne fail64
    cmpw $0,56(%rsi)
    jne fail64
    movl $8,ep_extra(%rip)
ep_atomic_offset_ready:
"""
    new=r"""
    cmpb $17,20(%rsi)
    je ep_atomic_offset_ready
    cmpb $44,20(%rsi)
    je ep_strict_atomic
    cmpb $0,20(%rsi)
    je ep_pad_header
    cmpb $60,20(%rsi)
    jne fail64
ep_pad_header:
    cmpb $0,55(%rsi)
    jne fail64
    movl $8,ep_extra(%rip)
    cmpb $17,54(%rsi)
    je ep_atomic_offset_ready
    cmpb $0,20(%rsi)
    jne fail64
    cmpb $60,54(%rsi)
    jne fail64
    cmpb $0,63(%rsi)
    jne fail64
    cmpb $17,62(%rsi)
    jne fail64
    movl $16,ep_extra(%rip)
    jmp ep_atomic_offset_ready
ep_strict_atomic:
    cmpb $17,54(%rsi)
    jne fail64
    cmpb $0,55(%rsi)
    jne fail64
    cmpw $0,56(%rsi)
    jne fail64
    movl $8,ep_extra(%rip)
ep_atomic_offset_ready:
"""
    for a,b in ((old,new),("call net_udp6_endpoint_receive_atomic_enabled\n","call net_udp6_endpoint_receive_pad_enabled\n")):
        assert s.count(a)==1
        s=s.replace(a,b)
    return s

def prepare(d,core,kernel):
    for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
    q=qemu.subject(d,"pad-ep-queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
    subjects,adapter=mixed.build_subjects(d,core)
    fixture=d/"pad-ep-observer.S";fixture.write_text(derive())
    return fixture,adapter,[q,*subjects]

def traffic():
    frames=[];parts=list(pad.partitions(6))
    for i in range(160):
        typ=(i//2)%4
        n=(0,1456,8,1448,127,1448,1232,1440)[i%8]
        if i<32:port=3771 if i%2==0 else 3772
        elif i<48:port=3774
        elif i<64:port=3773 if i%2==0 else 3772
        elif i<144:port=(3773,3772,3771,3774,3773,3772)[i%6]
        else:port=3771
        bad=64<=i<144
        data=bytes((j+17*i)%251 for j in range(n))
        if typ==0:f=endpoint.packet(port,data)
        elif typ==1:
            flags=(1,2,4,8)[i%4] if bad and i%7==0 else 0
            f=atomic.atomic_frame(port,data,flags=flags,reserved=1 if bad and i%11==0 else 0,next_header=44 if bad and i%13==0 else 17)
        else:
            types=((0,) if i%3 else (60,)) if typ==2 else (0,60)
            if bad and i%9==0:types=(60,0)
            if bad and i%13==0:types=(0,0)
            if len(types)==2 and len(data)>1440:data=data[:1440]
            pads=[parts[(i+j)%len(parts)] for j in range(len(types))]
            if bad and i%5==0:pads[0]=b"\x02\x00"+bytes(4)
            if bad and i%7==0:pads[-1]=b"\x01\x04\x01\0\0\0"
            f=pad.make_frame(port,data,types,pads)
        if bad and i%17==0:
            altered=bytearray(f);altered[-1]^=1;f=bytes(altered)
        frames.append(f)
    return frames

def main():
    p=argparse.ArgumentParser();p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--qemu",type=Path,required=True)
    a=p.parse_args();core=a.core.resolve();kernel=a.kernel.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==qemu.KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);tlv,_=pad.build_tlv_oracle(a.linux_source,d);skip,_=base.build_oracle(a.linux_source,d);find_oracle,_=find.build_oracle(a.linux_source,d)
        fixture,adapter,subjects=prepare(d,core,kernel)
        frames=traffic();image,digest=qemu.build(d,fixture,adapter,subjects,len(frames))
        ref=mixed.Reference()
        assert ref.bind(0,0,3771,0)==0 and ref.bind(1,0,3771,0)==endpoint.DUP and ref.bind(1,0,3772,0)==0
        idx=0
        count={"direct_published":0,"atomic_published":0,"single_pad_published":0,"double_pad_published":0,"single_pad_max":0,"double_pad_max":0,"full":0,"bad_frame":0,"unknown":0,"taken":0,"empty":0,"capacity":0,"stale":0}
        def expected(oracle,frame,cap,state):
            nonlocal idx
            if idx==16:assert ref.bind(0,1,3771,0)==owner.BUSY
            if idx==48:
                assert ref.bind(0,1,3771,0)==0
                assert ref.bind(0,0,3772,1)==endpoint.DUP
                assert ref.bind(0,0,3773,0)==owner.STALE
                assert ref.bind(0,0,3773,1)==0
                assert ref.take(0,0,0,1464)[0]==owner.STALE
            r=ref.receive_pad(frame,tlv,oracle,find_oracle)
            if r<1465:
                if frame[20]==17:k="direct_published"
                elif frame[20]==44:k="atomic_published"
                elif frame[20]==0 and frame[54]==60:
                    k="double_pad_published";count["double_pad_max"]+=len(frame)==1518
                else:
                    k="single_pad_published";count["single_pad_max"]+=len(frame)==1518
                count[k]+=1
            elif r==owner.NOSPACE:count["full"]+=1
            elif r==owner.BAD:count["bad_frame"]+=1
            else:assert r==endpoint.MISSING;count["unknown"]+=1
            i=1 if idx<32 else (0 if 48<=idx<64 else idx&1)
            g=ref.generations[i];epoch=ref.queues[i].deq
            tr,out=ref.take(i,g,epoch,1464)
            count["stale"]+=2
            if tr<1465:
                count["taken"]+=1;count["capacity"]+=tr>0
                crc=zlib.crc32(out[:tr])
            else:
                assert tr==owner.EMPTY;count["empty"]+=1;crc=0
            meta=struct.pack("<IIIIIIII",tr,i,crc,zlib.crc32(ref.bytes()),ref.queues[0].enq,ref.queues[0].deq,ref.queues[1].enq,ref.queues[1].deq)
            idx+=1
            return r,meta+b"\xa5"*(cap-len(meta))
        result=qemu.execute(a.qemu.resolve(),image,frames,skip,expected_fn=expected,meta_words=8)
        assert idx==len(frames) and all(q.enq==q.deq for q in ref.queues)
        kinds=("direct_published","atomic_published","single_pad_published","double_pad_published")
        assert sum(count[k] for k in kinds)==count["taken"] and all(count[k]>0 for k in kinds)
        assert count["single_pad_max"]>0 and count["double_pad_max"]>0
        controls={}
        for macro in ("NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            img,sha=qemu.build(d,fixture,adapter,subjects,1,macro)
            controls[macro]={**qemu.execute(a.qemu.resolve(),img,frames[:1],skip,error=True,expected_fn=expected,meta_words=8),"image_sha256":sha}
        print(json.dumps({"normal":result,**count,"binding_lifecycle":{"bind_success":3,"unbind_success":1,"duplicate_refusal":2,"busy_unbind_refusal":1,"old_bind_stale_refusal":1,"old_take_stale_refusal":1},"descriptor_controls":controls,"image_sha256":digest,"derived_observer_sha256":base.sha(fixture.read_bytes()),"native_text_exact":True,"no_socket_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
