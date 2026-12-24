#!/usr/bin/env python3
"""Actual QEMU e1000 two local UDP endpoint bindings and independent FIFOs."""
import argparse
import json
from pathlib import Path
import struct
import tempfile
import zlib
import test_linux_ipv6_skip_exthdr as base
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_ext_dispatch as dispatch
import test_net_ipv6_exthdr_qemu as qemu
import test_net_udp6_owned_receive as owner
import test_net_udp6_owned_receive_qemu as owner_qemu
import test_net_udp6_endpoints as endpoint

OBSERVER=r"""
    movb $'E',stage(%rip)
    call snapshot_dma
    call snapshot_configuration
    testl %r12d,%r12d
    jne ep_init_done
    call ep_initialize
ep_init_done:
    cmpl $16,%r12d
    jne ep_rebind_check
    /* Port A has four retained datagrams: unbind must refuse. */
    call ep_snapshot_table
    movl $0xbb0e0100,ep_bind_cmd(%rip)
    movl $0,ep_bind_cmd+4(%rip)
    call ep_bind_args
    cmpl $-16,%eax
    jne fail64
    call ep_table_unchanged
ep_rebind_check:
    cmpl $48,%r12d
    jne ep_frame
    /* A and B drained. Reset A's FIFO epoch and advance binding generation. */
    call ep_snapshot_table
    movl $0xbb0e0100,ep_bind_cmd(%rip)
    movl $0,ep_bind_cmd+4(%rip)
    call ep_bind_args
    testl %eax,%eax
    jne fail64
    movl $0,ep_selected(%rip)
    call ep_other_unchanged
    cmpl $1,ep_table+12(%rip)
    jne fail64
    cmpb $0,ep_table+8(%rip)
    jne fail64
    cmpl $0,ep_table+32(%rip)
    jne fail64
    cmpl $0,ep_table+36(%rip)
    jne fail64
    call ep_snapshot_table
    movl $0xbc0e0000,ep_bind_cmd(%rip)
    movl $1,ep_bind_cmd+4(%rip)
    call ep_bind_args
    cmpl $-98,%eax
    jne fail64
    call ep_table_unchanged
    movl $0xbd0e0000,ep_bind_cmd(%rip)
    movl $0,ep_bind_cmd+4(%rip)
    call ep_bind_args
    cmpl $-11,%eax
    jne fail64
    call ep_table_unchanged
    movl $1,ep_bind_cmd+4(%rip)
    call ep_bind_args
    testl %eax,%eax
    jne fail64
    movl $0,ep_selected(%rip)
    call ep_other_unchanged
    call ep_snapshot_table
    call ep_fill_output
    movb $0,ep_take_cmd(%rip)
    movl $0,ep_take_cmd+1(%rip)
    movl $0,ep_take_cmd+5(%rip)
    movl $1464,%ecx
    call ep_take_args
    cmpl $-11,%eax
    jne fail64
    call ep_table_unchanged
    call ep_output_unchanged
ep_frame:
    call ep_snapshot_table
    movq %r13,%rdi
    shlq $11,%rdi
    addq $(DMA+0x2000),%rdi
    movq %r14,%rsi
    leaq ep_table(%rip),%rdx
    movl $11976,%ecx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    call net_udp6_endpoint_receive
    movl %eax,inspect_result(%rip)
    testl %eax,%eax
    jns ep_received
    cmpl $-74,%eax
    je ep_receive_refused
    cmpl $-2,%eax
    je ep_receive_refused
    cmpl $-28,%eax
    jne fail64
ep_receive_refused:
    call ep_table_unchanged
    jmp ep_consumer
ep_received:
    cmpl $1456,%eax
    ja fail64
    movl %eax,ep_length(%rip)
    movq %r13,%rsi
    shlq $11,%rsi
    addq $(DMA+0x2000+56),%rsi
    movw 0(%rsi),%ax
    cmpw ep_table+16(%rip),%ax
    jne ep_route_b
    movl $0,ep_selected(%rip)
    jmp ep_route_checked
ep_route_b:
    cmpw ep_table+6000(%rip),%ax
    jne fail64
    movl $1,ep_selected(%rip)
ep_route_checked:
    call ep_other_unchanged
    call ep_record_address
    movl 24(%rdi),%eax
    decl %eax
    movl %eax,%edx
    andl $3,%eax
    imull $1488,%eax,%eax
    leaq 32(%rdi,%rax),%rdi
    cmpb $1,4(%rdi)
    jne fail64
    shrl $2,%edx
    cmpl %edx,8(%rdi)
    jne fail64
    movzwl 12(%rdi),%eax
    cmpl ep_length(%rip),%eax
    jne fail64
    movq %r13,%rsi
    shlq $11,%rsi
    addq $(DMA+0x2000+54),%rsi
    movl 0(%rsi),%eax
    cmpl %eax,14(%rdi)
    jne fail64
    addq $8,%rsi
    addq $24,%rdi
    movl ep_length(%rip),%ecx
    testl %ecx,%ecx
    repe cmpsb
    jne fail64
ep_consumer:
    call ep_snapshot_table
    call ep_fill_output
    /* Hold port A through RX ring reuse; after rebinding, hold B. */
    cmpl $32,%r12d
    jb ep_choose_b
    cmpl $48,%r12d
    jb ep_choose_parity
    cmpl $64,%r12d
    jb ep_choose_a
ep_choose_parity:
    movl %r12d,%eax
    andl $1,%eax
    movl %eax,ep_selected(%rip)
    jmp ep_take_control
ep_choose_a:
    movl $0,ep_selected(%rip)
    jmp ep_take_control
ep_choose_b:
    movl $1,ep_selected(%rip)
ep_take_control:
    call ep_record_address
    movl ep_selected(%rip),%eax
    movb %al,ep_take_cmd(%rip)
    movl 4(%rdi),%eax
    incl %eax
    movl %eax,ep_take_cmd+1(%rip)
    movl 28(%rdi),%eax
    movl %eax,ep_take_cmd+5(%rip)
    movl $1464,%ecx
    call ep_take_args
    cmpl $-11,%eax
    jne fail64
    call ep_table_unchanged
    call ep_output_unchanged
    decl ep_take_cmd+1(%rip)
    incl ep_take_cmd+5(%rip)
    movl $1464,%ecx
    call ep_take_args
    cmpl $-11,%eax
    jne fail64
    call ep_table_unchanged
    call ep_output_unchanged
    decl ep_take_cmd+5(%rip)
    call ep_record_address
    cmpb $0,20(%rdi)
    jne ep_take_nonempty
    movl $1464,%ecx
    call ep_take_args
    cmpl $-61,%eax
    jne fail64
    movl %eax,ep_taken_result(%rip)
    movl $0,ep_payload_crc(%rip)
    call ep_table_unchanged
    call ep_output_unchanged
    jmp ep_done
ep_take_nonempty:
    movl 28(%rdi),%eax
    andl $3,%eax
    movl %eax,ep_selected_slot(%rip)
    imull $1488,%eax,%eax
    leaq 32(%rdi,%rax),%rdi
    movzwl 12(%rdi),%ecx
    movl %ecx,ep_length(%rip)
    testl %ecx,%ecx
    jz ep_take_exact
    decl %ecx
    call ep_take_args
    cmpl $-28,%eax
    jne fail64
    call ep_table_unchanged
    call ep_output_unchanged
ep_take_exact:
    movl ep_length(%rip),%ecx
    call ep_take_args
    cmpl ep_length(%rip),%eax
    jne fail64
    movl %eax,ep_taken_result(%rip)
    /* Independent old endpoint FIFO slot snapshot proves delayed consume. */
    movl ep_selected(%rip),%eax
    imull $5984,%eax,%eax
    leaq ep_snapshot+40(%rip),%rsi
    addq %rax,%rsi
    movl ep_selected_slot(%rip),%eax
    imull $1488,%eax,%eax
    addq %rax,%rsi
    addq $24,%rsi
    leaq ep_taken(%rip),%rdi
    movl ep_length(%rip),%ecx
    testl %ecx,%ecx
    repe cmpsb
    jne fail64
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    cmpq %rax,ep_taken_guard(%rip)
    jne fail64
    movl $1472,%ecx
    subl ep_length(%rip),%ecx
    repe scasb
    jne fail64
    call ep_other_unchanged
    call ep_record_address
    movl ep_selected_slot(%rip),%eax
    imull $1488,%eax,%eax
    leaq 32(%rdi,%rax),%rdi
    movabsq $0x0000000058523655,%rax
    cmpq %rax,0(%rdi)
    jne fail64
    movl ep_take_cmd+5(%rip),%eax
    shrl $2,%eax
    incl %eax
    cmpl %eax,8(%rdi)
    jne fail64
    addq $12,%rdi
    xorl %eax,%eax
    movl $1476,%ecx
    repe scasb
    jne fail64
    leaq ep_taken(%rip),%rdi
    movl ep_length(%rip),%esi
    call owner_crc32
    movl %eax,ep_payload_crc(%rip)
ep_done:
    call ep_guards
    call unchanged_dma
    leaq ep_table(%rip),%rdi
    movl $11976,%esi
    call owner_crc32
    movl %eax,ep_table_crc(%rip)
    movq %r13,%rdi
    shlq $11,%rdi
    addq $(DMA+0x2000),%rdi
    movq %r14,%rsi
    call owner_crc32
    movl %eax,inspect_crc(%rip)
    movb $'G',%al
    outb %al,$0xe9
    movl %r12d,%eax
    call hex32
    movl %r14d,%eax
    call hex32
    movl 12(%rbp),%eax
    call hex32
    movl inspect_result(%rip),%eax
    call hex32
    movl ep_taken_result(%rip),%eax
    call hex32
    movl ep_selected(%rip),%eax
    call hex32
    movl ep_payload_crc(%rip),%eax
    call hex32
    movl ep_table_crc(%rip),%eax
    call hex32
    movl ep_table+32(%rip),%eax
    call hex32
    movl ep_table+36(%rip),%eax
    call hex32
    movl ep_table+6016(%rip),%eax
    call hex32
    movl ep_table+6020(%rip),%eax
    call hex32
    movl inspect_crc(%rip),%eax
    call hex32
    movb $'d',result_marker(%rip)
    jmp release_rx
"""
HELPERS=r"""
ep_initialize:
    movl $0x50453655,ep_table(%rip)
    movl $0x34513655,ep_table+24(%rip)
    movl $0x34513655,ep_table+6008(%rip)
    movl $0x58523655,ep_table+40(%rip)
    movl $0x58523655,ep_table+1528(%rip)
    movl $0x58523655,ep_table+3016(%rip)
    movl $0x58523655,ep_table+4504(%rip)
    movl $0x58523655,ep_table+6024(%rip)
    movl $0x58523655,ep_table+7512(%rip)
    movl $0x58523655,ep_table+9000(%rip)
    movl $0x58523655,ep_table+10488(%rip)
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    movq %rax,ep_before(%rip)
    movq %rax,ep_after(%rip)
    movl $0xbb0e0000,ep_bind_cmd(%rip)
    movl $0,ep_bind_cmd+4(%rip)
    call ep_bind_args
    testl %eax,%eax
    jne fail64
    call ep_snapshot_table
    movl $0xbb0e0001,ep_bind_cmd(%rip)
    call ep_bind_args
    cmpl $-98,%eax
    jne fail64
    call ep_table_unchanged
    movl $0xbc0e0001,ep_bind_cmd(%rip)
    call ep_bind_args
    testl %eax,%eax
    jne fail64
    movl $1,ep_selected(%rip)
    jmp ep_other_unchanged
ep_bind_args:
    leaq ep_bind_cmd(%rip),%rdi
    movl $8,%esi
    xorl %edx,%edx
    xorl %ecx,%ecx
    leaq ep_table(%rip),%r8
    movl $11976,%r9d
    jmp udp6_endpoint_bind
ep_take_args:
    leaq ep_take_cmd(%rip),%rdi
    movl $9,%esi
    leaq ep_taken(%rip),%rdx
    leaq ep_table(%rip),%r8
    movl $11976,%r9d
    jmp net_udp6_endpoint_take
ep_record_address:
    movl ep_selected(%rip),%eax
    imull $5984,%eax,%eax
    leaq ep_table+8(%rip),%rdi
    addq %rax,%rdi
    ret
ep_snapshot_table:
    leaq ep_table(%rip),%rsi
    leaq ep_snapshot(%rip),%rdi
    movl $1497,%ecx
    rep movsq
    ret
ep_table_unchanged:
    leaq ep_table(%rip),%rsi
    leaq ep_snapshot(%rip),%rdi
    movl $1497,%ecx
    repe cmpsq
    jne fail64
    jmp ep_guards
ep_other_unchanged:
    movl $1,%eax
    subl ep_selected(%rip),%eax
    imull $5984,%eax,%eax
    leaq ep_table+8(%rip),%rsi
    leaq ep_snapshot+8(%rip),%rdi
    addq %rax,%rsi
    addq %rax,%rdi
    movl $748,%ecx
    repe cmpsq
    jne fail64
    jmp ep_guards
ep_guards:
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    cmpq %rax,ep_before(%rip)
    jne fail64
    cmpq %rax,ep_after(%rip)
    jne fail64
    ret
ep_fill_output:
    leaq ep_taken_guard(%rip),%rdi
    movl $185,%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    ret
ep_output_unchanged:
    leaq ep_taken_guard(%rip),%rdi
    movl $185,%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    repe scasq
    jne fail64
    ret
""" +owner_qemu.HELPERS[owner_qemu.HELPERS.index("owner_crc32:"):]
BSS=r"""
.balign 16
ep_before: .skip 8
ep_table: .skip 11976
ep_after: .skip 8
ep_snapshot: .skip 11976
ep_taken_guard: .skip 8
ep_taken: .skip 1464
ep_taken_after: .skip 8
ep_bind_cmd: .skip 8
ep_take_cmd: .skip 9
.balign 4
ep_selected: .skip 4
ep_selected_slot: .skip 4
ep_length: .skip 4
ep_taken_result: .skip 4
ep_payload_crc: .skip 4
ep_table_crc: .skip 4
"""
def derive():
    s=qemu.derive()
    for a,b in ((qemu.OBSERVER,OBSERVER),("hex32:\n",HELPERS+"hex32:\n"),("inspect_result: .skip 4\n","inspect_result: .skip 4\n"+BSS)):
        assert s.count(a)==1
        s=s.replace(a,b)
    return s

def prepare(d,core,kernel):
    for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
    q=qemu.subject(d,"ep-queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
    subjects,adapter=endpoint.build_subjects(d,core)
    fixture=d/"ep-observer.S";fixture.write_text(derive())
    return fixture,adapter,[q,*subjects]

def traffic():
    frames=[]
    for i in range(128):
        n=(0,1,8,31,127,511,1232,1456)[i%8]
        if i<32:port=3771 if i%2==0 else 3772
        elif i<48:port=3774
        elif i<64:port=3773 if i%2==0 else 3772
        elif i<112:port=(3773,3772,3771,3774,3773,3772)[i%6]
        else:port=3771
        frame=bytearray(endpoint.packet(port,bytes((j+17*i)%251 for j in range(n))))
        if i>=64 and i<112 and i%11==0:frame[61]^=1
        frames.append(bytes(frame))
    return frames

def main():
    p=argparse.ArgumentParser();p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--qemu",type=Path,required=True)
    a=p.parse_args();core=a.core.resolve();kernel=a.kernel.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==qemu.KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,_=base.build_oracle(a.linux_source,d)
        fixture,adapter,subjects=prepare(d,core,kernel)
        frames=traffic();image,digest=qemu.build(d,fixture,adapter,subjects,len(frames))
        ref=endpoint.Reference()
        assert ref.bind(0,0,3771,0)==0 and ref.bind(1,0,3771,0)==endpoint.DUP and ref.bind(1,0,3772,0)==0
        idx=0
        count={"published":0,"full":0,"bad_frame":0,"unknown":0,"taken":0,"empty":0,"capacity":0,"stale":0}
        def expected(oracle,frame,cap,state):
            nonlocal idx
            if idx==16:assert ref.bind(0,1,3771,0)==owner.BUSY
            if idx==48:
                assert ref.bind(0,1,3771,0)==0
                assert ref.bind(0,0,3772,1)==endpoint.DUP
                assert ref.bind(0,0,3773,0)==owner.STALE
                assert ref.bind(0,0,3773,1)==0
                assert ref.take(0,0,0,1464)[0]==owner.STALE
            r=ref.receive(frame,oracle)
            if r<1465:count["published"]+=1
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
        result=qemu.execute(a.qemu.resolve(),image,frames,oracle,expected_fn=expected,meta_words=8)
        assert idx==len(frames) and all(q.enq==q.deq for q in ref.queues)
        assert count["published"]==count["taken"] and count["full"]>0 and ref.generations==[1,0]
        controls={}
        for macro in ("NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            img,sha=qemu.build(d,fixture,adapter,subjects,1,macro)
            controls[macro]={**qemu.execute(a.qemu.resolve(),img,frames[:1],oracle,error=True,expected_fn=expected,meta_words=8),"image_sha256":sha}
        print(json.dumps({"normal":result,**count,"binding_lifecycle":{"bind_success":3,"unbind_success":1,"duplicate_refusal":2,"busy_unbind_refusal":1,"old_bind_stale_refusal":1,"old_take_stale_refusal":1},"descriptor_controls":controls,"image_sha256":digest,"derived_observer_sha256":base.sha(fixture.read_bytes()),"native_text_exact":True,"no_socket_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
