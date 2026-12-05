"""HeptaKernel-owned typed full-CPL3-frame compiler extension.

This authors ordinary Core HIA compiler source. Its verified native parser
admits one terminal operation under a separate profile; its native lowering
uses the compiler's instruction emitters. No assembly object or pre-encoded
instruction blob is used as the implementation. GNU as is only an independent
qualification oracle. The existing upstream source checkout stays unchanged.
"""
from __future__ import annotations

from unittest.mock import patch

PROFILE = "hepta.hia.program.user-frame.v1"
WORD = "x86.irq.restore_user_frame"
EFFECTS = ("privilege", "read", "trap")
ALLOWED_FLAGS = 0x250FD7
REQUIRED_FLAGS = 0x202
INSTRUCTION_CAPACITY = 11000


def extend_source(source, replace_once):
    # Existing profile state values 2..8 select already qualified terminal
    # exports. Nine admits only this new profile until its sole terminal is
    # validated; it then shares the normal terminal shape/sentinel checks.
    old = """        if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
        else:
            expect(s, w, @hepta.hia.program.v8@)"""
    new = """        if get(w, 8) == @hepta.hia.program.user-frame.v1@:
            put(w, 200, 9)
            expect(s, w, @hepta.hia.program.user-frame.v1@)
        else:
            if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
                put(w, 200, 1)
                expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
            else:
                expect(s, w, @hepta.hia.program.v8@)"""
    source = replace_once(source, old, new)
    for offset in (232, 640):
        source = replace_once(source,
            f"        if get(w, 200) == 1 and get(w, {offset}) != 1:",
            f"        if (get(w, 200) == 1 or get(w, 200) == 9) and get(w, {offset}) != 1:")
    source = replace_once(source,
        """        if token == @privilege@ or token == @atomic@:
            if get(w, 200) != 1:""",
        """        if token == @privilege@ or token == @atomic@:
            if get(w, 200) != 1 and get(w, 200) != 9:""")
    source = replace_once(source,
        "        if get(w, 200) >= 2:",
        """        if get(w, 200) == 9:
            fail(w, 65)
        if get(w, 200) >= 2:""")
    source = replace_once(source,
        "def instruction_effects(op:u64) -> u64:",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.irq.restore_user_frame@:
        return 26""")
    source = replace_once(source,
        "    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:",
        """    if op == @x86.irq.restore_user_frame@:
        return user_frame_instruction(s, o, w, n, t)
    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:""")
    return source + LOWERING


# Explicit native encoders, with architectural opcode/ModRM fields kept
# separate. They run in every self-hosted compiler, not in the host author.
LOWERING = r'''
def user_frame_reg(o:mutbuf, w:mutbuf, opcode:u64, source:u64, target:u64) -> u64:
    emit(o, w, 0x48)
    emit(o, w, opcode)
    emit(o, w, 0xc0 + source * 8 + target)
    return 0

def user_frame_imm(o:mutbuf, w:mutbuf, opcode:u64, extension:u64, reg:u64, value:u64, size:u64) -> u64:
    emit(o, w, 0x48)
    emit(o, w, opcode)
    emit(o, w, 0xc0 + extension * 8 + reg)
    emit_bytes(o, w, value, size)
    return 0

def user_frame_guard(o:mutbuf, w:mutbuf, condition:u64) -> u64:
    # Jcc +2 skips exactly UD2 when the guard succeeds.
    emit(o, w, 0x70 + condition)
    emit(o, w, 2)
    emit(o, w, 0x0f)
    emit(o, w, 0x0b)
    return 0

def user_frame_selector(o:mutbuf, w:mutbuf, segment:u64, selector:u64) -> u64:
    # MOV DX,Sreg; CMP DX,imm8. A 16-bit comparison ignores upper RDX.
    emit(o, w, 0x66)
    emit(o, w, 0x8c)
    emit(o, w, 0xc2 + segment * 8)
    # STAR gives CS 0x08/SS 0x10; the IDT gives CS 0x18/null SS on a
    # CPL3 transition. Clear only bit 4: CS must then be 8, SS must be 0.
    # Every other selector bit remains checked.
    emit(o, w, 0x66)
    emit(o, w, 0x81)
    emit(o, w, 0xe2)
    emit_bytes(o, w, 0xffef, 2)
    emit(o, w, 0x66)
    emit(o, w, 0x83)
    emit(o, w, 0xfa)
    emit(o, w, selector)
    user_frame_guard(o, w, 4)
    return 0

def user_frame_pop(o:mutbuf, w:mutbuf, reg:u64) -> u64:
    if reg >= 8:
        emit(o, w, 0x41)
    emit(o, w, 0x58 + (reg & 7))
    return 0

def user_frame_instruction(s:readbuf, o:mutbuf, w:mutbuf, n:u64, t:u64) -> u64:
    if get(w, 200) != 9 or n != 1 or t != 0 or get(w, 288) != 0:
        return fail(w, 65)
    if get(w, 72) != 0 or get(w, 88) != 0 or get(w, 112) != 1 or get(w, 648) != 1:
        return fail(w, 65)
    if get(w, FBASE + 24) != 1 or get(w, FBASE + 184) != 0 or get(w, FBASE + 176) != 26:
        return fail(w, 65)
    if get(w, ARGS) != 0 or variable(w, 0) != 1:
        return fail(w, 65)
    expect(s, w, 10)
    if get(w, 8) != @trap@:
        return fail(w, 65)
    if get(w, 40) != 0:
        return 0
    put(w, 200, 2)
    load_var(o, w, 0, 0, 0)
    # RAX holds the immutable caller-owned frame. Refuse its geometry before
    # any frame memory access: nonzero, aligned, and all 160 bytes below 2^47.
    user_frame_reg(o, w, 0x85, 0, 0)
    user_frame_guard(o, w, 5)
    user_frame_imm(o, w, 0xf7, 0, 0, 15, 4)
    user_frame_guard(o, w, 4)
    user_frame_reg(o, w, 0x89, 0, 2)
    user_frame_imm(o, w, 0xc1, 5, 2, 47, 1)
    user_frame_reg(o, w, 0x85, 2, 2)
    user_frame_guard(o, w, 4)
    mem(o, w, 0x8d, 2, 0, 159)
    user_frame_imm(o, w, 0xc1, 5, 2, 47, 1)
    user_frame_reg(o, w, 0x85, 2, 2)
    user_frame_guard(o, w, 4)
    # The caller is the qualified supervisor code/data pair with IF clear.
    emit(o, w, 0x9c)
    emit(o, w, 0x5a)
    user_frame_imm(o, w, 0xf7, 0, 2, 0x200, 4)
    user_frame_guard(o, w, 4)
    user_frame_selector(o, w, 1, 0x08)
    user_frame_selector(o, w, 2, 0)
    # Compare the full saved qwords, not a truncated segment selector.
    mem(o, w, 0x8b, 2, 0, 128)
    user_frame_imm(o, w, 0x81, 7, 2, 0x43, 4)
    user_frame_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 152)
    user_frame_imm(o, w, 0x81, 7, 2, 0x3b, 4)
    user_frame_guard(o, w, 4)
    # Nonzero lower-half user RIP and RSP. User RSP need not be aligned.
    offset = 120
    while offset <= 144:
        mem(o, w, 0x8b, 2, 0, offset)
        user_frame_reg(o, w, 0x85, 2, 2)
        user_frame_guard(o, w, 5)
        user_frame_imm(o, w, 0xc1, 5, 2, 47, 1)
        user_frame_reg(o, w, 0x85, 2, 2)
        user_frame_guard(o, w, 4)
        offset = offset + 24
    # TEST r64,imm32 sign-extends the complement, rejecting high/reserved
    # bits too. RF is admitted unchanged for actual page-fault recovery.
    mem(o, w, 0x8b, 2, 0, 136)
    user_frame_imm(o, w, 0xf7, 0, 2, 0xffdaf028, 4)
    user_frame_guard(o, w, 4)
    user_frame_imm(o, w, 0x81, 4, 2, 0x202, 4)
    user_frame_imm(o, w, 0x81, 7, 2, 0x202, 4)
    user_frame_guard(o, w, 4)
    # All guards precede the commit. No field or borrowed frame is written.
    user_frame_reg(o, w, 0x89, 0, 4)
    reg = 15
    while reg >= 8:
        user_frame_pop(o, w, reg)
        reg = reg - 1
    user_frame_pop(o, w, 5)
    user_frame_pop(o, w, 7)
    user_frame_pop(o, w, 6)
    user_frame_pop(o, w, 2)
    user_frame_pop(o, w, 1)
    user_frame_pop(o, w, 3)
    user_frame_pop(o, w, 0)
    emit(o, w, 0x48)
    emit(o, w, 0xcf)
    # The source's mandatory trap-user terminator emits the final UD2.
    return 0
'''


def candidate_source(upstream):
    """Extend the exact pinned author at its final Core-source boundary."""
    gen = upstream.gen
    original_document = gen.document

    def document(*args, **kwargs):
        words = dict(gen.W)
        for word in (PROFILE, WORD):
            if word in words or len(word) > 32:
                raise ValueError("extension token is not fresh and bounded")
            words[word] = max(words.values()) + 1
        source = extend_source(gen.SOURCE, upstream.replace_once)
        with patch.multiple(gen, SOURCE=source, W=words):
            return original_document(*args, **kwargs)

    with patch.object(gen, "document", document), \
            patch.object(upstream, "CANDIDATE_INSTRUCTIONS", INSTRUCTION_CAPACITY):
        return upstream.candidate_source()


def program(*, profile=PROFILE, effects=EFFECTS, typ="u64", operation=None,
            terminator="trap user", returns="", module="selfhost_elf",
            exports="f0", extra=""):
    op = operation if operation is not None else f"  _ = {WORD}(v0)\n"
    export_line = f"exports({exports})\n" if exports is not None else ""
    return (f"hia-asm.v1 {profile} {module}\n" + export_line +
            f"fn f0(v0:{typ}) -> ({returns}) effects({','.join(effects)}) entry(b0)\n"
            f"block b0(v0:{typ})\n" + op + f"  {terminator}\nend\n" + extra).encode()


# Independent mnemonic specification: never consumed by candidate_source or
# by an executing native compiler. The assembler's shortest encoding can
# differ from the deliberately uniform emitter, so qualification compares
# decoded ordered instruction semantics as well as the final terminal bytes.
ORACLE = r'''.text
.macro guard condition
\condition 1f
ud2
1:
.endm
.global user_frame_oracle
user_frame_oracle:
testq %rax,%rax
guard jnz
testq $15,%rax
guard jz
movq %rax,%rdx
shrq $47,%rdx
testq %rdx,%rdx
guard jz
leaq 159(%rax),%rdx
shrq $47,%rdx
testq %rdx,%rdx
guard jz
pushfq
popq %rdx
testq $0x200,%rdx
guard jz
movw %cs,%dx
andw $0xffef,%dx
cmpw $0x08,%dx
guard je
movw %ss,%dx
andw $0xffef,%dx
cmpw $0,%dx
guard je
movq 128(%rax),%rdx
cmpq $0x43,%rdx
guard je
movq 152(%rax),%rdx
cmpq $0x3b,%rdx
guard je
movq 120(%rax),%rdx
testq %rdx,%rdx
guard jnz
shrq $47,%rdx
testq %rdx,%rdx
guard jz
movq 144(%rax),%rdx
testq %rdx,%rdx
guard jnz
shrq $47,%rdx
testq %rdx,%rdx
guard jz
movq 136(%rax),%rdx
testq $-2428888,%rdx
guard jz
andq $0x202,%rdx
cmpq $0x202,%rdx
guard je
movq %rax,%rsp
popq %r15
popq %r14
popq %r13
popq %r12
popq %r11
popq %r10
popq %r9
popq %r8
popq %rbp
popq %rdi
popq %rsi
popq %rdx
popq %rcx
popq %rbx
popq %rax
iretq
ud2
'''
