#!/usr/bin/env python3
"""Actual e1000 DMA RX -> staged FIFO, delayed take survives RX ring reuse."""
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
import test_net_udp6_fifo as fifo

OBSERVER=r"""
    movb $'E',stage(%rip)
    call snapshot_dma
    call snapshot_configuration
    testl %r12d,%r12d
    jne fifo_initialized
    movl $0x34513655,fifo_queue(%rip)
    movl $0x58523655,fifo_queue+16(%rip)
    movl $0x58523655,fifo_queue+1504(%rip)
    movl $0x58523655,fifo_queue+2992(%rip)
    movl $0x58523655,fifo_queue+4480(%rip)
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    movq %rax,fifo_before(%rip)
    movq %rax,fifo_after(%rip)
fifo_initialized:
    call fifo_header_check
    call fifo_snapshot_queue
    movl fifo_enq(%rip),%eax
    incl %eax
    movl %eax,fifo_command(%rip)
    call fifo_receive_args
    cmpl $-11,%eax
    jne fail64
    call fifo_queue_unchanged
    decl fifo_command(%rip)
    call fifo_receive_args
    movl %eax,inspect_result(%rip)
    testl %eax,%eax
    jns fifo_published
    cmpl $-74,%eax
    je fifo_refused
    cmpl $-28,%eax
    jne fail64
fifo_refused:
    call fifo_queue_unchanged
    jmp fifo_after_receive
fifo_published:
    cmpl $1456,%eax
    ja fail64
    movl %eax,fifo_length(%rip)
    movl fifo_enq(%rip),%eax
    andl $3,%eax
    movl %eax,fifo_selected(%rip)
    call fifo_slot_address
    cmpb $1,4(%rdi)
    jne fail64
    movl fifo_enq(%rip),%eax
    shrl $2,%eax
    cmpl %eax,8(%rdi)
    jne fail64
    movzwl 12(%rdi),%eax
    cmpl fifo_length(%rip),%eax
    jne fail64
    movq %r13,%rsi
    shlq $11,%rsi
    addq $(DMA+0x2000+54),%rsi
    movl 0(%rsi),%eax
    cmpl %eax,14(%rdi)
    jne fail64
    addq $8,%rsi
    addq $24,%rdi
    movl fifo_length(%rip),%ecx
    testl %ecx,%ecx
    repe cmpsb
    jne fail64
    call fifo_other_slots_unchanged
    incl fifo_enq(%rip)
    call fifo_header_check
fifo_after_receive:
    movl $-4096,fifo_take_result(%rip)
    movl $0,fifo_payload_crc(%rip)
    /* Hold the first four copied datagrams across two full RX ring laps.
       Then consume one on even frame indices. Last eight frames drain. */
    cmpl $32,%r12d
    jb fifo_done
    cmpl $160,%r12d
    jae fifo_turn
    testl $1,%r12d
    jnz fifo_done
fifo_turn:
    leaq fifo_taken_guard(%rip),%rdi
    movl $185,%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    call fifo_snapshot_queue
    movl fifo_deq(%rip),%eax
    incl %eax
    movl %eax,fifo_command(%rip)
    movl $1464,%ecx
    call fifo_take_args
    cmpl $-11,%eax
    jne fail64
    call fifo_queue_unchanged
    call fifo_output_unchanged
    decl fifo_command(%rip)
    movl fifo_enq(%rip),%eax
    cmpl fifo_deq(%rip),%eax
    jne fifo_nonempty
    movl $1464,%ecx
    call fifo_take_args
    cmpl $-61,%eax
    jne fail64
    movl %eax,fifo_take_result(%rip)
    call fifo_queue_unchanged
    call fifo_output_unchanged
    jmp fifo_done
fifo_nonempty:
    movl fifo_deq(%rip),%eax
    andl $3,%eax
    movl %eax,fifo_selected(%rip)
    call fifo_slot_address
    movzwl 12(%rdi),%ecx
    movl %ecx,fifo_length(%rip)
    testl %ecx,%ecx
    jz fifo_take_exact
    decl %ecx
    call fifo_take_args
    cmpl $-28,%eax
    jne fail64
    call fifo_queue_unchanged
    call fifo_output_unchanged
fifo_take_exact:
    movl fifo_length(%rip),%ecx
    call fifo_take_args
    cmpl fifo_length(%rip),%eax
    jne fail64
    movl %eax,fifo_take_result(%rip)
    /* Compare taken data with independent old queue snapshot, not current DMA. */
    movl fifo_selected(%rip),%eax
    imull $1488,%eax,%eax
    leaq fifo_snapshot+40(%rip),%rsi
    addq %rax,%rsi
    leaq fifo_taken(%rip),%rdi
    movl fifo_length(%rip),%ecx
    testl %ecx,%ecx
    repe cmpsb
    jne fail64
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    cmpq %rax,fifo_taken_guard(%rip)
    jne fail64
    movl $1472,%ecx
    subl fifo_length(%rip),%ecx
    repe scasb
    jne fail64
    call fifo_slot_address
    movabsq $0x0000000058523655,%rax
    cmpq %rax,0(%rdi)
    jne fail64
    movl fifo_deq(%rip),%eax
    shrl $2,%eax
    incl %eax
    cmpl %eax,8(%rdi)
    jne fail64
    addq $12,%rdi
    xorl %eax,%eax
    movl $1476,%ecx
    repe scasb
    jne fail64
    call fifo_other_slots_unchanged
    incl fifo_deq(%rip)
    call fifo_header_check
    leaq fifo_taken(%rip),%rdi
    movl fifo_length(%rip),%esi
    call owner_crc32
    movl %eax,fifo_payload_crc(%rip)
fifo_done:
    call fifo_header_check
    call unchanged_dma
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
    movl fifo_take_result(%rip),%eax
    call hex32
    movl fifo_payload_crc(%rip),%eax
    call hex32
    movl fifo_enq(%rip),%eax
    call hex32
    movl fifo_deq(%rip),%eax
    call hex32
    movzbl fifo_queue+4(%rip),%eax
    call hex32
    movl inspect_crc(%rip),%eax
    call hex32
    movb $'d',result_marker(%rip)
    jmp release_rx
"""
HELPERS=r"""
fifo_receive_args:
    movq %r13,%rdi
    shlq $11,%rdi
    addq $(DMA+0x2000),%rdi
    movq %r14,%rsi
    leaq fifo_queue(%rip),%rdx
    movl $5968,%ecx
    leaq fifo_command(%rip),%r8
    movl $4,%r9d
    jmp net_udp6_fifo_receive
fifo_take_args:
    leaq fifo_command(%rip),%rdi
    movl $4,%esi
    leaq fifo_taken(%rip),%rdx
    leaq fifo_queue(%rip),%r8
    movl $5968,%r9d
    jmp net_udp6_fifo_take
fifo_slot_address:
    movl fifo_selected(%rip),%eax
    imull $1488,%eax,%eax
    leaq fifo_queue+16(%rip),%rdi
    addq %rax,%rdi
    ret
fifo_header_check:
    cmpl $0x34513655,fifo_queue(%rip)
    jne fail64
    cmpb $0,fifo_queue+7(%rip)
    jne fail64
    movl fifo_enq(%rip),%eax
    movl fifo_deq(%rip),%ecx
    cmpl %eax,fifo_queue+8(%rip)
    jne fail64
    cmpl %ecx,fifo_queue+12(%rip)
    jne fail64
    movl %eax,%edx
    subl %ecx,%edx
    cmpl $4,%edx
    ja fail64
    cmpb %dl,fifo_queue+4(%rip)
    jne fail64
    andl $3,%eax
    andl $3,%ecx
    cmpb %al,fifo_queue+6(%rip)
    jne fail64
    cmpb %cl,fifo_queue+5(%rip)
    jne fail64
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    cmpq %rax,fifo_before(%rip)
    jne fail64
    cmpq %rax,fifo_after(%rip)
    jne fail64
    ret
fifo_snapshot_queue:
    leaq fifo_queue(%rip),%rsi
    leaq fifo_snapshot(%rip),%rdi
    movl $746,%ecx
    rep movsq
    ret
fifo_queue_unchanged:
    leaq fifo_queue(%rip),%rsi
    leaq fifo_snapshot(%rip),%rdi
    movl $746,%ecx
    repe cmpsq
    jne fail64
    jmp fifo_header_check
fifo_other_slots_unchanged:
    xorl %r10d,%r10d
fifo_other_loop:
    cmpl $4,%r10d
    je fifo_other_done
    cmpl fifo_selected(%rip),%r10d
    je fifo_other_next
    movl %r10d,%eax
    imull $1488,%eax,%eax
    leaq fifo_queue+16(%rip),%rsi
    leaq fifo_snapshot+16(%rip),%rdi
    addq %rax,%rsi
    addq %rax,%rdi
    movl $186,%ecx
    repe cmpsq
    jne fail64
fifo_other_next:
    incl %r10d
    jmp fifo_other_loop
fifo_other_done:
    ret
fifo_output_unchanged:
    leaq fifo_taken_guard(%rip),%rdi
    movl $185,%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    repe scasq
    jne fail64
    ret
""" +owner_qemu.HELPERS[owner_qemu.HELPERS.index("owner_crc32:"):]
BSS=r"""
.balign 16
fifo_before: .skip 8
fifo_queue: .skip 5968
fifo_after: .skip 8
fifo_snapshot: .skip 5968
fifo_taken_guard: .skip 8
fifo_taken: .skip 1464
fifo_taken_after: .skip 8
fifo_enq: .skip 4
fifo_deq: .skip 4
fifo_command: .skip 4
fifo_selected: .skip 4
fifo_length: .skip 4
fifo_take_result: .skip 4
fifo_payload_crc: .skip 4
"""
def derive():
    s=qemu.derive()
    for a,b in ((qemu.OBSERVER,OBSERVER),("hex32:\n",HELPERS+"hex32:\n"),("inspect_result: .skip 4\n","inspect_result: .skip 4\n"+BSS)):
        assert s.count(a)==1
        s=s.replace(a,b)
    return s

def prepare(d,core,kernel):
    for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
    q=qemu.subject(d,"fifo-queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
    subjects,adapter=fifo.build_subjects(d,core)
    fixture=d/"fifo-observer.S";fixture.write_text(derive())
    return fixture,adapter,[q,*subjects]

def traffic():
    frames=[]
    for i in range(160):
        n=(0,1,8,31,127,511,1232,1456)[i%8]
        p=dispatch.udp_packet(bytes((j+13*i)%251 for j in range(n)))
        if i>=32 and i%7 in (2,4):
            p=bytearray(p);p[47]^=1;p=bytes(p)
        frames.append(inspect.make_frame(p))
    for i in range(8):
        frames.append(inspect.make_frame(inspect.make_ip(59,bytes(8))))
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
        ref=fifo.Reference();idx=0
        count={"published":0,"full":0,"invalid_frame":0,"taken":0,"empty":0,"insufficient_capacity":0,"stale":0}
        def expected(oracle,frame,cap,state):
            nonlocal idx
            r=ref.receive(frame,ref.enq,oracle);count["stale"]+=1
            if r<1465:count["published"]+=1
            elif r==fifo.FULL:count["full"]+=1
            else:assert r==owner.BAD;count["invalid_frame"]+=1
            tr=0xfffff000;crc=0
            if idx>=32 and (idx%2==0 or idx>=160):
                count["stale"]+=1
                tr,out=ref.take(ref.deq,1464)
                if tr<1465:
                    count["taken"]+=1;count["insufficient_capacity"]+=tr>0
                    crc=zlib.crc32(out[:tr])
                else:assert tr==owner.EMPTY;count["empty"]+=1
            idx+=1
            meta=struct.pack("<IIIII",tr,crc,ref.enq,ref.deq,ref.enq-ref.deq)
            return r,meta+b"\xa5"*(cap-len(meta))
        result=qemu.execute(a.qemu.resolve(),image,frames,oracle,expected_fn=expected,meta_words=5)
        assert idx==len(frames) and ref.enq==ref.deq and count["published"]==count["taken"]
        assert count["full"]>=28 and count["taken"]>16
        controls={}
        for macro in ("NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            img,sha=qemu.build(d,fixture,adapter,subjects,1,macro)
            controls[macro]={**qemu.execute(a.qemu.resolve(),img,frames[:1],oracle,error=True,expected_fn=expected,meta_words=5),"image_sha256":sha}
        print(json.dumps({"normal":result,**count,"initial_held_frames":32,"descriptor_controls":controls,"image_sha256":digest,"derived_observer_sha256":base.sha(fixture.read_bytes()),"native_text_exact":True,"no_socket_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
