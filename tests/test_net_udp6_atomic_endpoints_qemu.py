#!/usr/bin/env python3
"""Actual e1000 RX mixed direct/strict atomic UDP endpoint FIFO lifecycle."""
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
import test_net_udp6_endpoints_qemu as endpoint_qemu
import test_ipv6_atomic_udp_input as atomic
import test_net_udp6_atomic_endpoints as mixed

def derive():
    s=endpoint_qemu.derive()
    old=r"""
    movq %r13,%rsi
    shlq $11,%rsi
    addq $(DMA+0x2000+56),%rsi
    movw 0(%rsi),%ax
"""
    new=r"""
    movq %r13,%rsi
    shlq $11,%rsi
    addq $(DMA+0x2000),%rsi
    movl $0,ep_extra(%rip)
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
    addq $56,%rsi
    movl ep_extra(%rip),%eax
    addq %rax,%rsi
    movw 0(%rsi),%ax
"""
    patches=(
        ("call net_udp6_endpoint_receive\n","call net_udp6_endpoint_receive_atomic_enabled\n"),
        (old,new),
        ("    addq $(DMA+0x2000+54),%rsi\n","    addq $(DMA+0x2000+54),%rsi\n    movl ep_extra(%rip),%eax\n    addq %rax,%rsi\n"),
        ("ep_length: .skip 4\n","ep_length: .skip 4\nep_extra: .skip 4\n"),
    )
    for a,b in patches:
        assert s.count(a)==1,a
        s=s.replace(a,b)
    return s

def prepare(d,core,kernel):
    for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
    q=qemu.subject(d,"atomic-ep-queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
    subjects,adapter=mixed.build_subjects(d,core)
    fixture=d/"atomic-ep-observer.S";fixture.write_text(derive())
    return fixture,adapter,[q,*subjects]

def traffic():
    frames=[]
    for i in range(144):
        n=(0,1,8,31,127,511,1232,1448)[i%8]
        if i<32:port=3771 if i%2==0 else 3772
        elif i<48:port=3774
        elif i<64:port=3773 if i%2==0 else 3772
        elif i<128:port=(3773,3772,3771,3774,3773,3772)[i%6]
        else:port=3771
        data=bytes((j+17*i)%251 for j in range(n))
        is_atomic=(i//2)%2==0 or i%8==7
        if is_atomic:
            bad=i>=64 and i<128
            flags=(1,2,4,8,65535)[(i//3)%5] if bad and i%5==0 else 0
            reserved=1 if bad and i%7==0 else 0
            nxt=44 if bad and i%11==0 else 17
            f=atomic.atomic_frame(port,data,flags,reserved,nxt)
            if bad and i%13==0:
                p=f[14:]
                f=inspect.make_frame(inspect.make_ip(0,bytes((44,0))+bytes(6)+p[40:]))
        else:f=endpoint.packet(port,data)
        if 64<=i<128 and i%17==0:
            q=bytearray(f);q[69 if f[20]==44 else 61]^=1;f=bytes(q)
        frames.append(f)
    return frames

def main():
    p=argparse.ArgumentParser();p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--qemu",type=Path,required=True)
    a=p.parse_args();core=a.core.resolve();kernel=a.kernel.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==qemu.KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);skip,_=base.build_oracle(a.linux_source,d);find_oracle,_=find.build_oracle(a.linux_source,d)
        fixture,adapter,subjects=prepare(d,core,kernel)
        frames=traffic();image,digest=qemu.build(d,fixture,adapter,subjects,len(frames))
        ref=mixed.Reference()
        assert ref.bind(0,0,3771,0)==0 and ref.bind(1,0,3771,0)==endpoint.DUP and ref.bind(1,0,3772,0)==0
        idx=0
        count={"direct_published":0,"atomic_published":0,"atomic_max_frame":0,"full":0,"bad_frame":0,"unknown":0,"taken":0,"empty":0,"capacity":0,"stale":0}
        def expected(oracle,frame,cap,state):
            nonlocal idx
            if idx==16:assert ref.bind(0,1,3771,0)==owner.BUSY
            if idx==48:
                assert ref.bind(0,1,3771,0)==0
                assert ref.bind(0,0,3772,1)==endpoint.DUP
                assert ref.bind(0,0,3773,0)==owner.STALE
                assert ref.bind(0,0,3773,1)==0
                assert ref.take(0,0,0,1464)[0]==owner.STALE
            r=ref.receive_atomic(frame,oracle,find_oracle)
            if r<1465:
                count["atomic_published" if frame[20]==44 else "direct_published"]+=1
                count["atomic_max_frame"]+=frame[20]==44 and len(frame)==1518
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
        assert count["direct_published"]+count["atomic_published"]==count["taken"] and count["direct_published"]>0 and count["atomic_published"]>0 and count["atomic_max_frame"]>0
        controls={}
        for macro in ("NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            img,sha=qemu.build(d,fixture,adapter,subjects,1,macro)
            controls[macro]={**qemu.execute(a.qemu.resolve(),img,frames[:1],skip,error=True,expected_fn=expected,meta_words=8),"image_sha256":sha}
        print(json.dumps({"normal":result,**count,"binding_lifecycle":{"bind_success":3,"unbind_success":1,"duplicate_refusal":2,"busy_unbind_refusal":1,"old_bind_stale_refusal":1,"old_take_stale_refusal":1},"descriptor_controls":controls,"image_sha256":digest,"derived_observer_sha256":base.sha(fixture.read_bytes()),"native_text_exact":True,"no_socket_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
