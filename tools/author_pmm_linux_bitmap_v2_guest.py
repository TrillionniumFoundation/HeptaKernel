#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add generation witnesses and actual-return transport to the frozen PMM observer."""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PARENT = ROOT / "tests/fixtures/pmm_contiguous.S"
OUTPUT = ROOT / "tests/fixtures/pmm_linux_bitmap_v2.S"
PARENT_GIT_BLOB = "d9735a2d7c464edf1c42b97487823509bdab92bd"


def generated():
    raw = PARENT.read_bytes()
    assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == PARENT_GIT_BLOB
    source = raw.decode()

    def replace(before, after):
        nonlocal source
        assert source.count(before) == 1, before
        source = source.replace(before, after)

    replace(" * Contiguous claim/release and whole-state validation run in original HIA.",
            " * Linux zero-area claim/release decisions execute in native HIA.\n"
            " * Generation and live-state witnesses belong to this independent observer.")
    replace(".code32\n.global _start", r""".macro emit_buffer label, count
    leaq \label(%rip),%rsi
    movl $\count,%ecx
.Lemit_loop\@:
    movb (%rsi),%al
    outb %al,$0xe9
    incq %rsi
    decl %ecx
    jnz .Lemit_loop\@
.endm
.code32
.global _start""")
    replace("    leaq fail64(%rip),%rax", "    leaq exception64(%rip),%rax")
    replace("admit_arena:\n", "admit_arena:\n    movq $1,failure_stage(%rip)\n")
    replace("call_allocator:\n    call pmm_f0", "call_allocator:\n    movq $10,failure_stage(%rip)\n    call pmm_f0")
    replace("after_allocator:\n    cmpl 32(%r12),%eax", """after_allocator:
    movl %eax,last_status(%rip)
    movl $CASE_COUNT,%eax
    subl %r13d,%eax
    movl %eax,case_index(%rip)
    movb $'D',%al
    outb %al,$0xe9
    emit_buffer case_index, 8
    emit_buffer last_status, 8
    emit_buffer request, 32
    emit_buffer reply, 24
    emit_buffer state, STATE_BYTES
    emit_buffer state_guard_before, 8
    emit_buffer state_guard_after, 8
    emit_buffer request_guard_before, 8
    emit_buffer request_guard_after, 8
    emit_buffer reply_guard_before, 8
    emit_buffer reply_guard_after, 8
    movq $20,failure_stage(%rip)
    movl last_status(%rip),%eax
    cmpl 32(%r12),%eax""")
    replace("    movq %r12,%rsi\n    leaq request(%rip),%rdi\n    movl $32,%ecx\n    repe cmpsb", "    movq $30,failure_stage(%rip)\n    movq %r12,%rsi\n    leaq request(%rip),%rdi\n    movl $32,%ecx\n    repe cmpsb")
    replace("    leaq 32(%r12),%rsi", "    movq $40,failure_stage(%rip)\n    leaq 32(%r12),%rsi")
    replace("    leaq 64(%r12),%rsi", "    movq $50,failure_stage(%rip)\n    leaq 64(%r12),%rsi")
    replace("    movabsq $0x9192939495969798,%rax\n    cmpq", "    movq $60,failure_stage(%rip)\n    movabsq $0x9192939495969798,%rax\n    cmpq")
    replace("    movq 56(%r12),%rax", "    movq $70,failure_stage(%rip)\n    movq 56(%r12),%rax")
    replace("""fill_page:
    movq %r14,%rdi
    movabsq $0xa5b6c7d812345678,%rax
    xorq %rdi,%rax
    movl $512,%ecx
    rep stosq
    addq $4096,%r14""", """fill_page:
    movq $80,failure_stage(%rip)
    movq %r14,%r8
    subq $0x601000,%r8
    shrq $12,%r8
    cmpq $3,%r8
    jb fail64
    cmpq $129,%r8
    jae fail64
    leaq page_live(%rip),%r9
    cmpq $0,(%r9,%r8,8)
    jne fail64
    movq $1,(%r9,%r8,8)
    leaq page_generation(%rip),%r9
    incq (%r9,%r8,8)
    movq (%r9,%r8,8),%r10
    testq %r10,%r10
    jz fail64
    cmpq $1,%r10
    je first_generation
    incq reused_pages(%rip)
first_generation:
    movq %r10,%rax
    shlq $32,%rax
    movabsq $0xa5b6c7d812345678,%r11
    xorq %r11,%rax
    xorq %r14,%rax
    movq %r14,%rdi
#ifdef SKIP_REUSE_FILL
    cmpq $1,%r10
    ja fill_skipped
#endif
    movl $512,%ecx
    rep stosq
    incq written_pages(%rip)
fill_skipped:
    addq $4096,%r14""")
    replace("""verify_page:
    movq %r14,%rdi
    movabsq $0xa5b6c7d812345678,%rax
    xorq %rdi,%rax
    movl $512,%ecx
4:  cmpq %rax,(%rdi)
    jne fail64
    addq $8,%rdi
    loop 4b
    addq $4096,%r14""", """verify_page:
    movq $90,failure_stage(%rip)
    movq %r14,%r8
    subq $0x601000,%r8
    shrq $12,%r8
    cmpq $3,%r8
    jb fail64
    cmpq $129,%r8
    jae fail64
    leaq page_live(%rip),%r9
    cmpq $1,(%r9,%r8,8)
    jne fail64
    leaq page_generation(%rip),%r9
    movq (%r9,%r8,8),%rax
    testq %rax,%rax
    jz fail64
    shlq $32,%rax
    movabsq $0xa5b6c7d812345678,%r11
    xorq %r11,%rax
    xorq %r14,%rax
    movq %r14,%rdi
    movq $91,failure_stage(%rip)
    movl $512,%ecx
4:  cmpq %rax,(%rdi)
    jne fail64
    addq $8,%rdi
    loop 4b
    leaq page_live(%rip),%r9
    movq $0,(%r9,%r8,8)
    incq verified_pages(%rip)
    addq $4096,%r14""")
    replace("    decl %r13d\n    jnz case_loop\n#ifdef INVALID_STATE", """    decl %r13d
    jnz case_loop
    movq $100,failure_stage(%rip)
    leaq page_live(%rip),%rdi
    movl $129,%ecx
    xorl %eax,%eax
    repe scasq
    jne fail64
    movq written_pages(%rip),%rax
    cmpq verified_pages(%rip),%rax
    jne fail64
    movb $'T',%al
    outb %al,$0xe9
    emit_buffer written_pages, 8
    emit_buffer verified_pages, 8
    emit_buffer reused_pages, 8
    emit_buffer page_generation, 1032
    emit_buffer page_live, 1032
#ifdef INVALID_STATE""")
    replace("fail64:\n    movb $'F',%al\n    outb %al,$0xe9\n    movl $17,%eax", """exception64:
    movq $250,failure_stage(%rip)
fail64:
    movb $'F',%al
    outb %al,$0xe9
    emit_buffer failure_stage, 8
    emit_buffer case_index, 8
    movl $17,%eax""")
    replace("corrupted: .skip 8\n.balign 16", """corrupted: .skip 8
case_index: .skip 8
last_status: .skip 8
failure_stage: .skip 8
written_pages: .skip 8
verified_pages: .skip 8
reused_pages: .skip 8
page_generation: .skip 1032
page_live: .skip 1032
.balign 16""")
    return source.encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    raw = generated()
    if args.check:
        assert OUTPUT.read_bytes() == raw
    else:
        OUTPUT.write_bytes(raw)
    print("PMM Linux bitmap v2 guest observer: PASS")


if __name__ == "__main__":
    main()
