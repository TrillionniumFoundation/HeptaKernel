"""Separate RF-preserving CPL0 IRQ contract, authored as Core HIA source.

The native compiler emits instruction fields itself. The mnemonic oracle is
independent qualification input and never supplies implementation bytes. The
original kernel profile and its deliberately narrower flag contract stay intact.
"""
from __future__ import annotations

from unittest.mock import patch

PROFILE = "hepta.hia.program.kernel-rf.v1"
WORD = "x86.irq.dispatch_kernel_rf"
EFFECTS = ("privilege", "read", "write", "trap")
ALLOWED_FLAGS = 0x10AD7
REQUIRED_FLAGS = 2
INSTRUCTION_CAPACITY = 11000


def extend_source(source, replace_once):
    old = """        if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
        else:
            expect(s, w, @hepta.hia.program.v8@)"""
    new = """        if get(w, 8) == @hepta.hia.program.kernel-rf.v1@:
            put(w, 200, 9)
            expect(s, w, @hepta.hia.program.kernel-rf.v1@)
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
    source = replace_once(source, "        if get(w, 200) >= 2:",
        """        if get(w, 200) == 9:
            fail(w, 65)
        if get(w, 200) >= 2:""")
    source = replace_once(source, "def instruction_effects(op:u64) -> u64:",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.irq.dispatch_kernel_rf@:
        return 30""")
    source = replace_once(source,
        "    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:",
        """    if op == @x86.irq.dispatch_kernel_rf@:
        return kernel_rf_instruction(s, w, n, t)
    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:""")
    anchor = "def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:"
    source = replace_once(source, anchor, anchor + """
    if get(w, 200) == 10:
        return kernel_rf_export(o, w, record)""")
    return source + LOWERING


LOWERING = r'''
def kernel_rf_reg(o:mutbuf, w:mutbuf, opcode:u64, source:u64, target:u64) -> u64:
    emit(o, w, 0x48)
    emit(o, w, opcode)
    emit(o, w, 0xc0 + source * 8 + target)
    return 0

def kernel_rf_imm(o:mutbuf, w:mutbuf, opcode:u64, extension:u64, reg:u64, value:u64, size:u64) -> u64:
    emit(o, w, 0x48)
    emit(o, w, opcode)
    emit(o, w, 0xc0 + extension * 8 + reg)
    emit_bytes(o, w, value, size)
    return 0

def kernel_rf_guard(o:mutbuf, w:mutbuf, condition:u64) -> u64:
    emit(o, w, 0x70 + condition)
    emit(o, w, 2)
    emit(o, w, 0x0f)
    emit(o, w, 0x0b)
    return 0

def kernel_rf_stack_reg(o:mutbuf, w:mutbuf, opcode:u64, reg:u64) -> u64:
    if reg >= 8:
        emit(o, w, 0x41)
    emit(o, w, opcode + (reg & 7))
    return 0

def kernel_rf_selector(o:mutbuf, w:mutbuf, segment:u64, selector:u64) -> u64:
    emit(o, w, 0x66)
    emit(o, w, 0x8c)
    emit(o, w, 0xc2 + segment * 8)
    emit(o, w, 0x66)
    emit(o, w, 0x83)
    emit(o, w, 0xfa)
    emit(o, w, selector)
    kernel_rf_guard(o, w, 4)
    return 0

def kernel_rf_frame_check(o:mutbuf, w:mutbuf) -> u64:
    # Validate the entire 160-byte geometry before the first frame load.
    kernel_rf_reg(o, w, 0x85, 0, 0)
    kernel_rf_guard(o, w, 5)
    kernel_rf_imm(o, w, 0xf7, 0, 0, 15, 4)
    kernel_rf_guard(o, w, 4)
    kernel_rf_reg(o, w, 0x89, 0, 2)
    kernel_rf_imm(o, w, 0xc1, 5, 2, 47, 1)
    kernel_rf_reg(o, w, 0x85, 2, 2)
    kernel_rf_guard(o, w, 4)
    mem(o, w, 0x8d, 2, 0, 159)
    kernel_rf_imm(o, w, 0xc1, 5, 2, 47, 1)
    kernel_rf_reg(o, w, 0x85, 2, 2)
    kernel_rf_guard(o, w, 4)
    emit(o, w, 0x9c)
    emit(o, w, 0x5a)
    kernel_rf_imm(o, w, 0xf7, 0, 2, 0x200, 4)
    kernel_rf_guard(o, w, 4)
    kernel_rf_selector(o, w, 1, 0x18)
    kernel_rf_selector(o, w, 2, 0x10)
    mem(o, w, 0x8b, 2, 0, 128)
    kernel_rf_imm(o, w, 0x81, 7, 2, 0x18, 4)
    kernel_rf_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 152)
    kernel_rf_imm(o, w, 0x81, 7, 2, 0x10, 4)
    kernel_rf_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 120)
    kernel_rf_reg(o, w, 0x85, 2, 2)
    kernel_rf_guard(o, w, 5)
    kernel_rf_imm(o, w, 0xc1, 5, 2, 47, 1)
    kernel_rf_reg(o, w, 0x85, 2, 2)
    kernel_rf_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 144)
    kernel_rf_reg(o, w, 0x85, 2, 2)
    kernel_rf_guard(o, w, 5)
    kernel_rf_imm(o, w, 0xf7, 0, 2, 15, 4)
    kernel_rf_guard(o, w, 4)
    kernel_rf_imm(o, w, 0xc1, 5, 2, 47, 1)
    kernel_rf_reg(o, w, 0x85, 2, 2)
    kernel_rf_guard(o, w, 4)
    # The sole new admitted bit is RF. It is never cleared or synthesized.
    mem(o, w, 0x8b, 2, 0, 136)
    kernel_rf_imm(o, w, 0xf7, 0, 2, 0xfffef528, 4)
    kernel_rf_guard(o, w, 4)
    kernel_rf_imm(o, w, 0xf7, 0, 2, 2, 4)
    kernel_rf_guard(o, w, 5)
    return 0

def kernel_rf_instruction(s:readbuf, w:mutbuf, n:u64, t:u64) -> u64:
    if get(w, 200) != 9 or n != 0 or t != 0 or get(w, 288) != 0:
        return fail(w, 65)
    if get(w, 72) != 0 or get(w, 88) != 0 or get(w, 112) != 1 or get(w, 648) != 1:
        return fail(w, 65)
    if get(w, FBASE + 24) != 0 or get(w, FBASE + 184) != 0 or get(w, FBASE + 176) != 30:
        return fail(w, 65)
    expect(s, w, 10)
    if get(w, 8) != @trap@:
        return fail(w, 65)
    if get(w, 40) != 0:
        return 0
    put(w, 200, 10)
    return 0

def kernel_rf_export(o:mutbuf, w:mutbuf, record:u64) -> u64:
    put(w, record + 32, get(w, 56))
    kernel_rf_stack_reg(o, w, 0x50, 0)
    kernel_rf_stack_reg(o, w, 0x50, 3)
    kernel_rf_stack_reg(o, w, 0x50, 1)
    kernel_rf_stack_reg(o, w, 0x50, 2)
    kernel_rf_stack_reg(o, w, 0x50, 6)
    kernel_rf_stack_reg(o, w, 0x50, 7)
    kernel_rf_stack_reg(o, w, 0x50, 5)
    reg = 8
    while reg <= 15:
        kernel_rf_stack_reg(o, w, 0x50, reg)
        reg = reg + 1
    emit(o, w, 0xfc)
    kernel_rf_reg(o, w, 0x89, 4, 0)
    kernel_rf_frame_check(o, w)
    kernel_rf_reg(o, w, 0x89, 0, 7)
    emit(o, w, 0xb9)
    emit_bytes(o, w, 0xc0000101, 4)
    emit(o, w, 0x0f)
    emit(o, w, 0x32)
    kernel_rf_imm(o, w, 0xc1, 4, 2, 32, 1)
    kernel_rf_reg(o, w, 0x09, 2, 0)
    kernel_rf_reg(o, w, 0x85, 0, 0)
    kernel_rf_guard(o, w, 5)
    kernel_rf_imm(o, w, 0xf7, 0, 0, 7, 4)
    kernel_rf_guard(o, w, 4)
    kernel_rf_reg(o, w, 0x89, 0, 2)
    kernel_rf_imm(o, w, 0xc1, 5, 2, 47, 1)
    kernel_rf_reg(o, w, 0x85, 2, 2)
    kernel_rf_guard(o, w, 4)
    mem(o, w, 0x8b, 0, 0, 0)
    kernel_rf_reg(o, w, 0x85, 0, 0)
    kernel_rf_guard(o, w, 5)
    kernel_rf_reg(o, w, 0x89, 0, 2)
    kernel_rf_imm(o, w, 0xc1, 5, 2, 47, 1)
    kernel_rf_reg(o, w, 0x85, 2, 2)
    kernel_rf_guard(o, w, 4)
    kernel_rf_imm(o, w, 0x83, 4, 4, 0xf0, 1)
    emit(o, w, 0xff)
    emit(o, w, 0xd0)
    kernel_rf_frame_check(o, w)
    kernel_rf_reg(o, w, 0x89, 0, 4)
    reg = 15
    while reg >= 8:
        kernel_rf_stack_reg(o, w, 0x58, reg)
        reg = reg - 1
    kernel_rf_stack_reg(o, w, 0x58, 5)
    kernel_rf_stack_reg(o, w, 0x58, 7)
    kernel_rf_stack_reg(o, w, 0x58, 6)
    kernel_rf_stack_reg(o, w, 0x58, 2)
    kernel_rf_stack_reg(o, w, 0x58, 1)
    kernel_rf_stack_reg(o, w, 0x58, 3)
    kernel_rf_stack_reg(o, w, 0x58, 0)
    emit(o, w, 0x48)
    emit(o, w, 0xcf)
    emit(o, w, 0x0f)
    emit(o, w, 0x0b)
    put(w, record + 40, get(w, 56) - get(w, record + 32))
    return 0
'''


def candidate_source(upstream):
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


def program(*, profile=PROFILE, effects=EFFECTS, params="", operation=None,
            terminator="trap user", returns="", module="selfhost_elf",
            exports="f0", extra=""):
    op = operation if operation is not None else f"  _ = {WORD}()\n"
    export_line = f"exports({exports})\n" if exports is not None else ""
    return (f"hia-asm.v1 {profile} {module}\n" + export_line +
            f"fn f0({params}) -> ({returns}) effects({','.join(effects)}) entry(b0)\n"
            f"block b0({params})\n" + op + f"  {terminator}\nend\n" + extra).encode()


# Independent assembler specification. Native compilation does not read this.
_CHECK = r'''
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
cmpw $0x18,%dx
guard je
movw %ss,%dx
cmpw $0x10,%dx
guard je
movq 128(%rax),%rdx
cmpq $0x18,%rdx
guard je
movq 152(%rax),%rdx
cmpq $0x10,%rdx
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
testq $15,%rdx
guard jz
shrq $47,%rdx
testq %rdx,%rdx
guard jz
movq 136(%rax),%rdx
testq $-68312,%rdx
guard jz
testq $2,%rdx
guard jnz
'''
_DISPATCH = r'''
movq %rax,%rdi
movl $0xc0000101,%ecx
rdmsr
shlq $32,%rdx
orq %rdx,%rax
testq %rax,%rax
guard jnz
testq $7,%rax
guard jz
movq %rax,%rdx
shrq $47,%rdx
testq %rdx,%rdx
guard jz
movq (%rax),%rax
testq %rax,%rax
guard jnz
movq %rax,%rdx
shrq $47,%rdx
testq %rdx,%rdx
guard jz
andq $-16,%rsp
call *%rax
'''
_REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
              "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
ORACLE = (r'''.text
.macro guard condition
\condition 1f
ud2
1:
.endm
.global kernel_rf_oracle
kernel_rf_oracle:
''' + "".join(f"pushq %{r}\n" for r in _REGISTERS) +
    "cld\nmovq %rsp,%rax\n" + _CHECK + _DISPATCH + _CHECK +
    "movq %rax,%rsp\n" + "".join(f"popq %{r}\n" for r in reversed(_REGISTERS)) +
    "iretq\nud2\n")
