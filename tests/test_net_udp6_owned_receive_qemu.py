#!/usr/bin/env python3
"""Actual QEMU e1000 RX DMA -> UDP mailbox publish/take -> original recycle."""
import argparse
import json
from pathlib import Path
import struct
import tempfile
import zlib
import test_linux_ipv6_skip_exthdr as base
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_ext_dispatch as dispatch
import test_net_ipv6_ext_dispatch_qemu as dispatch_qemu
import test_net_ipv6_exthdr_qemu as qemu
import test_net_udp6_owned_receive as owner

OBSERVER=r"""
    movb $'E',stage(%rip)
    call snapshot_dma
    call snapshot_configuration
    testl %r12d,%r12d
    jne owner_initialized
    movl $0x58523655,owner_slot(%rip)
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    movq %rax,owner_before(%rip)
    movq %rax,owner_after(%rip)
owner_initialized:
    call owner_empty_check
    leaq owner_taken_guard(%rip),%rdi
    movl $185,%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    rep stosq
    movl owner_epoch(%rip),%eax
    movl %eax,owner_command(%rip)
    call owner_receive_args
    movl %eax,inspect_result(%rip)
    movl owner_epoch(%rip),%ecx
    cmpl %ecx,owner_command(%rip)
    jne fail64
    testl %eax,%eax
    jns owner_published
    cmpl $-74,%eax
    jne fail64
    call owner_empty_check
    call owner_taken_untouched
    movl $-74,owner_taken_result(%rip)
    movl $0,owner_payload_crc(%rip)
    jmp owner_done
owner_published:
    cmpl $1456,%eax
    ja fail64
    movl %eax,owner_length(%rip)
    cmpb $1,owner_slot+4(%rip)
    jne fail64
    movzwl owner_slot+12(%rip),%ecx
    cmpl %eax,%ecx
    jne fail64
    movl owner_epoch(%rip),%eax
    cmpl %eax,owner_slot+8(%rip)
    jne fail64
    movq %r13,%rsi
    shlq $11,%rsi
    addq $(DMA+0x2000+54),%rsi
    movl 0(%rsi),%eax
    cmpl %eax,owner_slot+14(%rip)
    jne fail64
    addq $8,%rsi
    leaq owner_slot+24(%rip),%rdi
    movl owner_length(%rip),%ecx
    testl %ecx,%ecx
    repe cmpsb
    jne fail64
    /* Full owned slot snapshot across busy/stale/capacity refusal. */
    leaq owner_slot(%rip),%rsi
    leaq owner_snapshot(%rip),%rdi
    movl $186,%ecx
    rep movsq
    call owner_receive_args
    cmpl $-16,%eax
    jne fail64
    call owner_slot_unchanged
    incl owner_command(%rip)
    call owner_receive_args
    cmpl $-11,%eax
    jne fail64
    call owner_slot_unchanged
    movl $1464,%ecx
    call owner_take_args
    cmpl $-11,%eax
    jne fail64
    call owner_slot_unchanged
    call owner_taken_untouched
    decl owner_command(%rip)
    movl owner_length(%rip),%ecx
    testl %ecx,%ecx
    jz owner_take_exact
    decl %ecx
    call owner_take_args
    cmpl $-28,%eax
    jne fail64
    call owner_slot_unchanged
    call owner_taken_untouched
owner_take_exact:
    movl owner_length(%rip),%ecx
    call owner_take_args
    cmpl owner_length(%rip),%eax
    jne fail64
    movl %eax,owner_taken_result(%rip)
    incl owner_epoch(%rip)
    call owner_empty_check
    call owner_payload_compare
    /* Replayed old epoch and new empty epoch preserve output/slot. */
    movl $1464,%ecx
    call owner_take_args
    cmpl $-11,%eax
    jne fail64
    call owner_empty_check
    call owner_payload_compare
    incl owner_command(%rip)
    movl $1464,%ecx
    call owner_take_args
    cmpl $-61,%eax
    jne fail64
    call owner_empty_check
    call owner_payload_compare
    leaq owner_taken(%rip),%rdi
    movl owner_length(%rip),%esi
    call owner_crc32
    movl %eax,owner_payload_crc(%rip)
owner_done:
    movl owner_epoch(%rip),%eax
    cmpl owner_command(%rip),%eax
    jne fail64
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
    movl owner_taken_result(%rip),%eax
    call hex32
    movl owner_payload_crc(%rip),%eax
    call hex32
    movl owner_epoch(%rip),%eax
    call hex32
    movl inspect_crc(%rip),%eax
    call hex32
    movb $'d',result_marker(%rip)
    jmp release_rx
"""
HELPERS=r"""
owner_receive_args:
    movq %r13,%rdi
    shlq $11,%rdi
    addq $(DMA+0x2000),%rdi
    movq %r14,%rsi
    leaq owner_slot(%rip),%rdx
    movl $1488,%ecx
    leaq owner_command(%rip),%r8
    movl $4,%r9d
    jmp net_udp6_owned_receive
owner_take_args:
    leaq owner_command(%rip),%rdi
    movl $4,%esi
    leaq owner_taken(%rip),%rdx
    leaq owner_slot(%rip),%r8
    movl $1488,%r9d
    jmp udp6_owned_take
owner_empty_check:
    movabsq $0x0000000058523655,%rax
    cmpq %rax,owner_slot(%rip)
    jne fail64
    movl owner_epoch(%rip),%eax
    cmpl %eax,owner_slot+8(%rip)
    jne fail64
    leaq owner_slot+12(%rip),%rdi
    xorl %eax,%eax
    movl $1476,%ecx
    repe scasb
    jne fail64
    jmp owner_guard_check
owner_guard_check:
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    cmpq %rax,owner_before(%rip)
    jne fail64
    cmpq %rax,owner_after(%rip)
    jne fail64
    ret
owner_slot_unchanged:
    leaq owner_slot(%rip),%rsi
    leaq owner_snapshot(%rip),%rdi
    movl $186,%ecx
    repe cmpsq
    jne fail64
    jmp owner_guard_check
owner_taken_untouched:
    leaq owner_taken_guard(%rip),%rdi
    movl $185,%ecx
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    repe scasq
    jne fail64
    ret
owner_payload_compare:
    movq %r13,%rsi
    shlq $11,%rsi
    addq $(DMA+0x2000+62),%rsi
    leaq owner_taken(%rip),%rdi
    movl owner_length(%rip),%ecx
    testl %ecx,%ecx
    repe cmpsb
    jne fail64
    movabsq $0xa5a5a5a5a5a5a5a5,%rax
    cmpq %rax,owner_taken_guard(%rip)
    jne fail64
    movl $1472,%ecx
    subl owner_length(%rip),%ecx
    repe scasb
    jne fail64
    ret
owner_crc32:
    movl $-1,%eax
owner_crc_byte:
    testq %rsi,%rsi
    jz owner_crc_done
    movzbl (%rdi),%r8d
    xorl %r8d,%eax
    movl $8,%ecx
owner_crc_bit:
    shrl $1,%eax
    jnc owner_crc_next
    xorl $0xedb88320,%eax
owner_crc_next:
    loop owner_crc_bit
    incq %rdi
    decq %rsi
    jmp owner_crc_byte
owner_crc_done:
    notl %eax
    ret
"""
BSS=r"""
.balign 16
owner_before: .skip 8
owner_slot: .skip 1488
owner_after: .skip 8
owner_snapshot: .skip 1488
owner_taken_guard: .skip 8
owner_taken: .skip 1464
owner_taken_after: .skip 8
owner_epoch: .skip 4
owner_command: .skip 4
owner_length: .skip 4
owner_taken_result: .skip 4
owner_payload_crc: .skip 4
"""

def derive():
    s=qemu.derive()
    patches=((qemu.OBSERVER,OBSERVER),("hex32:\n",HELPERS+"hex32:\n"),("inspect_result: .skip 4\n","inspect_result: .skip 4\n"+BSS))
    for a,b in patches:
        assert s.count(a)==1
        s=s.replace(a,b)
    return s

def prepare(d,core,kernel):
    for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
    q=qemu.subject(d,"owner-queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
    subjects,adapter=owner.build_subjects(d,core)
    fixture=d/"owner-observer.S";fixture.write_text(derive())
    return fixture,adapter,[q,*subjects]

def traffic():
    f=dispatch_qemu.traffic()
    for n in (0,1,8,31,511,1456):
        for i in range(8):
            p=dispatch.udp_packet(bytes((j+i)%251 for j in range(n)))
            f.append(inspect.make_frame(p))
            bad=bytearray(p);bad[46]^=1
            f.append(inspect.make_frame(bad))
    return f

def main():
    p=argparse.ArgumentParser();p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--qemu",type=Path,required=True)
    a=p.parse_args();core=a.core.resolve();kernel=a.kernel.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==qemu.KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,_=base.build_oracle(a.linux_source,d)
        fixture,adapter,subjects=prepare(d,core,kernel)
        frames=traffic()
        image,digest=qemu.build(d,fixture,adapter,subjects,len(frames))
        epoch=0;nonempty=0
        def expected(oracle,frame,cap,state):
            nonlocal epoch,nonempty
            data=owner.expected_data(oracle,frame)
            if data is None:r=owner.BAD;meta=struct.pack("<III",owner.BAD,0,epoch)
            else:
                r=len(data);epoch+=1;nonempty+=bool(data)
                meta=struct.pack("<III",r,zlib.crc32(data),epoch)
            return r,meta+b"\xa5"*(cap-12)
        result=qemu.execute(a.qemu.resolve(),image,frames,oracle,expected_fn=expected,meta_words=3)
        controls={}
        for macro in ("NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            img,sha=qemu.build(d,fixture,adapter,subjects,1,macro)
            controls[macro]={**qemu.execute(a.qemu.resolve(),img,frames[:1],oracle,error=True,expected_fn=expected,meta_words=3),"image_sha256":sha}
        print(json.dumps({"normal":result,"published_and_consumed":epoch,"rejected_preserved_empty":len(frames)-epoch,"busy_refusals":epoch,"stale_refusals":3*epoch,"insufficient_capacity":nonempty,"empty_replay_refusals":epoch,"descriptor_controls":controls,"image_sha256":digest,"derived_observer_sha256":base.sha(fixture.read_bytes()),"native_text_exact":True,"physical_nic":False},sort_keys=True))
if __name__=="__main__":main()
