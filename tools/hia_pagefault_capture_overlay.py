"""Independent raw CPL3 page-fault capture, authored as Core HIA source.

The IDT14 interrupt gate must choose a separately owned, mapped IST stack.
Hardware supplies error/RIP/CS/RFLAGS/RSP/SS. Native code captures all GPRs
and CR2 before any RDMSR or callback. Its 176-byte frame preserves both raw
fault fields; trusted IA32_KERNEL_GS_BASE supplies a separate descriptor.
Active user GS is never dereferenced or swapped by this profile.
"""
from __future__ import annotations

from unittest.mock import patch

PROFILE = "hepta.hia.program.pagefault.v1"
WORD = "x86.pagefault.dispatch_user"
EFFECTS = ("privilege", "atomic", "read", "write", "trap")
ALLOWED_FLAGS = 0x250FD7
REQUIRED_FLAGS = 0x10202
INSTRUCTION_CAPACITY = 11000


def extend_source(source, replace_once):
    old = """        if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
        else:
            expect(s, w, @hepta.hia.program.v8@)"""
    new = """        if get(w, 8) == @hepta.hia.program.pagefault.v1@:
            put(w, 200, 9)
            expect(s, w, @hepta.hia.program.pagefault.v1@)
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
    if op == @x86.pagefault.dispatch_user@:
        return 62""")
    source = replace_once(source,
        "    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:",
        """    if op == @x86.pagefault.dispatch_user@:
        return pagefault_capture_instruction(s, w, n, t)
    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:""")
    anchor = "def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:"
    source = replace_once(source, anchor, anchor + """
    if get(w, 200) == 10:
        return pagefault_capture_export(o, w, record)""")
    return source + LOWERING


LOWERING = r'''
def pagefault_capture_reg(o:mutbuf, w:mutbuf, opcode:u64, source:u64, target:u64) -> u64:
    emit(o, w, 0x48)
    emit(o, w, opcode)
    emit(o, w, 0xc0 + source * 8 + target)
    return 0

def pagefault_capture_imm(o:mutbuf, w:mutbuf, opcode:u64, extension:u64, reg:u64, value:u64, size:u64) -> u64:
    emit(o, w, 0x48)
    emit(o, w, opcode)
    emit(o, w, 0xc0 + extension * 8 + reg)
    emit_bytes(o, w, value, size)
    return 0

def pagefault_capture_guard(o:mutbuf, w:mutbuf, condition:u64) -> u64:
    emit(o, w, 0x70 + condition)
    emit(o, w, 2)
    emit(o, w, 0x0f)
    emit(o, w, 0x0b)
    return 0

def pagefault_capture_stack_reg(o:mutbuf, w:mutbuf, opcode:u64, reg:u64) -> u64:
    if reg >= 8:
        emit(o, w, 0x41)
    emit(o, w, opcode + (reg & 7))
    return 0

def pagefault_capture_selector(o:mutbuf, w:mutbuf, segment:u64, selector:u64) -> u64:
    emit(o, w, 0x66)
    emit(o, w, 0x8c)
    emit(o, w, 0xc2 + segment * 8)
    emit(o, w, 0x66)
    emit(o, w, 0x83)
    emit(o, w, 0xfa)
    emit(o, w, selector)
    pagefault_capture_guard(o, w, 4)
    return 0

def pagefault_capture_frame_check(o:mutbuf, w:mutbuf) -> u64:
    # Full geometry before a frame read. Mapping/ownership are external.
    pagefault_capture_reg(o, w, 0x85, 0, 0)
    pagefault_capture_guard(o, w, 5)
    pagefault_capture_imm(o, w, 0xf7, 0, 0, 15, 4)
    pagefault_capture_guard(o, w, 4)
    pagefault_capture_reg(o, w, 0x89, 0, 2)
    pagefault_capture_imm(o, w, 0xc1, 5, 2, 47, 1)
    pagefault_capture_reg(o, w, 0x85, 2, 2)
    pagefault_capture_guard(o, w, 4)
    mem(o, w, 0x8d, 2, 0, 175)
    pagefault_capture_imm(o, w, 0xc1, 5, 2, 47, 1)
    pagefault_capture_reg(o, w, 0x85, 2, 2)
    pagefault_capture_guard(o, w, 4)
    emit(o, w, 0x9c)
    emit(o, w, 0x5a)
    pagefault_capture_imm(o, w, 0xf7, 0, 2, 0x200, 4)
    pagefault_capture_guard(o, w, 4)
    pagefault_capture_selector(o, w, 1, 0x18)
    pagefault_capture_selector(o, w, 2, 0x00)
    mem(o, w, 0x8b, 2, 0, 144)
    pagefault_capture_imm(o, w, 0x81, 7, 2, 0x43, 4)
    pagefault_capture_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 168)
    pagefault_capture_imm(o, w, 0x81, 7, 2, 0x3b, 4)
    pagefault_capture_guard(o, w, 4)
    offset = 136
    while offset <= 160:
        mem(o, w, 0x8b, 2, 0, offset)
        pagefault_capture_reg(o, w, 0x85, 2, 2)
        pagefault_capture_guard(o, w, 5)
        pagefault_capture_imm(o, w, 0xc1, 5, 2, 47, 1)
        pagefault_capture_reg(o, w, 0x85, 2, 2)
        pagefault_capture_guard(o, w, 4)
        offset = offset + 24
    mem(o, w, 0x8b, 2, 0, 152)
    pagefault_capture_imm(o, w, 0xf7, 0, 2, 0xffdaf028, 4)
    pagefault_capture_guard(o, w, 4)
    pagefault_capture_imm(o, w, 0x81, 4, 2, 0x10202, 4)
    pagefault_capture_imm(o, w, 0x81, 7, 2, 0x10202, 4)
    pagefault_capture_guard(o, w, 4)
    return 0

def pagefault_capture_instruction(s:readbuf, w:mutbuf, n:u64, t:u64) -> u64:
    if get(w, 200) != 9 or n != 0 or t != 0 or get(w, 288) != 0:
        return fail(w, 65)
    if get(w, 72) != 0 or get(w, 88) != 0 or get(w, 112) != 1 or get(w, 648) != 1:
        return fail(w, 65)
    if get(w, FBASE + 24) != 0 or get(w, FBASE + 184) != 0 or get(w, FBASE + 176) != 62:
        return fail(w, 65)
    expect(s, w, 10)
    if get(w, 8) != @trap@:
        return fail(w, 65)
    if get(w, 40) != 0:
        return 0
    put(w, 200, 10)
    return 0

def pagefault_capture_export(o:mutbuf, w:mutbuf, record:u64) -> u64:
    put(w, record + 32, get(w, 56))
    # The CPU has already selected the owned IST and pushed six fault words.
    # Capture every GPR before reading CR2 into a scratch register.
    pagefault_capture_stack_reg(o, w, 0x50, 0)
    pagefault_capture_stack_reg(o, w, 0x50, 3)
    pagefault_capture_stack_reg(o, w, 0x50, 1)
    pagefault_capture_stack_reg(o, w, 0x50, 2)
    pagefault_capture_stack_reg(o, w, 0x50, 6)
    pagefault_capture_stack_reg(o, w, 0x50, 7)
    pagefault_capture_stack_reg(o, w, 0x50, 5)
    reg = 8
    while reg <= 15:
        pagefault_capture_stack_reg(o, w, 0x50, reg)
        reg = reg + 1
    # Save actual CR2 before RDMSR, the callback or other faulting work.
    emit(o, w, 0x0f)
    emit(o, w, 0x20)
    emit(o, w, 0xd0)
    pagefault_capture_stack_reg(o, w, 0x50, 0)
    # The hardware RFLAGS (including RF/DF) and all GPRs are now captured.
    emit(o, w, 0xfc)
    pagefault_capture_reg(o, w, 0x89, 4, 0)
    pagefault_capture_frame_check(o, w)
    pagefault_capture_reg(o, w, 0x89, 0, 7)
    emit(o, w, 0xb9)
    emit_bytes(o, w, 0xc0000102, 4)
    emit(o, w, 0x0f)
    emit(o, w, 0x32)
    pagefault_capture_imm(o, w, 0xc1, 4, 2, 32, 1)
    pagefault_capture_reg(o, w, 0x09, 2, 0)
    pagefault_capture_reg(o, w, 0x85, 0, 0)
    pagefault_capture_guard(o, w, 5)
    pagefault_capture_imm(o, w, 0xf7, 0, 0, 7, 4)
    pagefault_capture_guard(o, w, 4)
    pagefault_capture_reg(o, w, 0x89, 0, 2)
    pagefault_capture_imm(o, w, 0xc1, 5, 2, 47, 1)
    pagefault_capture_reg(o, w, 0x85, 2, 2)
    pagefault_capture_guard(o, w, 4)
    mem(o, w, 0x8d, 2, 0, 15)
    pagefault_capture_imm(o, w, 0xc1, 5, 2, 47, 1)
    pagefault_capture_reg(o, w, 0x85, 2, 2)
    pagefault_capture_guard(o, w, 4)
    mem(o, w, 0x8b, 0, 0, 0)
    pagefault_capture_reg(o, w, 0x85, 0, 0)
    pagefault_capture_guard(o, w, 5)
    pagefault_capture_reg(o, w, 0x89, 0, 2)
    pagefault_capture_imm(o, w, 0xc1, 5, 2, 47, 1)
    pagefault_capture_reg(o, w, 0x85, 2, 2)
    pagefault_capture_guard(o, w, 4)
    pagefault_capture_imm(o, w, 0x83, 4, 4, 0xf0, 1)
    emit(o, w, 0xff)
    emit(o, w, 0xd0)
    pagefault_capture_frame_check(o, w)
    # Skip captured CR2, restore the 15 GPRs, then discard hardware error.
    mem(o, w, 0x8d, 4, 0, 8)
    reg = 15
    while reg >= 8:
        pagefault_capture_stack_reg(o, w, 0x58, reg)
        reg = reg - 1
    pagefault_capture_stack_reg(o, w, 0x58, 5)
    pagefault_capture_stack_reg(o, w, 0x58, 7)
    pagefault_capture_stack_reg(o, w, 0x58, 6)
    pagefault_capture_stack_reg(o, w, 0x58, 2)
    pagefault_capture_stack_reg(o, w, 0x58, 1)
    pagefault_capture_stack_reg(o, w, 0x58, 3)
    pagefault_capture_stack_reg(o, w, 0x58, 0)
    pagefault_capture_imm(o, w, 0x83, 0, 4, 8, 1)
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


# Independent GNU-as specification. No assembler bytes enter the compiler.
_CHECK = r'''
testq %rax,%rax
guard jnz
testq $15,%rax
guard jz
movq %rax,%rdx
shrq $47,%rdx
testq %rdx,%rdx
guard jz
leaq 175(%rax),%rdx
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
cmpw $0,%dx
guard je
movq 144(%rax),%rdx
cmpq $0x43,%rdx
guard je
movq 168(%rax),%rdx
cmpq $0x3b,%rdx
guard je
movq 136(%rax),%rdx
testq %rdx,%rdx
guard jnz
shrq $47,%rdx
testq %rdx,%rdx
guard jz
movq 160(%rax),%rdx
testq %rdx,%rdx
guard jnz
shrq $47,%rdx
testq %rdx,%rdx
guard jz
movq 152(%rax),%rdx
testq $-2428888,%rdx
guard jz
andq $0x10202,%rdx
cmpq $0x10202,%rdx
guard je
'''
_DISPATCH = r'''
movq %rax,%rdi
movl $0xc0000102,%ecx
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
leaq 15(%rax),%rdx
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
REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
ORACLE = (r'''.text
.macro guard condition
\condition 1f
ud2
1:
.endm
.global pagefault_capture_oracle
pagefault_capture_oracle:
''' + "".join(f"pushq %{r}\n" for r in REGISTERS) +
    "movq %cr2,%rax\npushq %rax\ncld\nmovq %rsp,%rax\n" +
    _CHECK + _DISPATCH + _CHECK + "leaq 8(%rax),%rsp\n" +
    "".join(f"popq %{r}\n" for r in reversed(REGISTERS)) +
    "addq $8,%rsp\niretq\nud2\n")


