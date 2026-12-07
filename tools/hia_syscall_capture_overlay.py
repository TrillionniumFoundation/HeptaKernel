"""Independent raw SYSCALL capture, authored as ordinary Core HIA source.

The native compiler emits opcode and operand fields. The separate mnemonic
oracle is qualification input and never supplies implementation bytes.
The first instruction is SWAPGS. The first memory operation is the atomic
exchange of RSP with GS:8; its mapped, exclusively owned kernel descriptor
and stack are entry preconditions, not properties that later guards prove.
"""
from __future__ import annotations

from unittest.mock import patch

PROFILE = "hepta.hia.program.syscall.v1"
WORD = "x86.syscall.dispatch_user"
EFFECTS = ("privilege", "atomic", "read", "write", "trap")
ALLOWED_FLAGS = 0x250FD7
REQUIRED_FLAGS = 0x202
INSTRUCTION_CAPACITY = 11000


def extend_source(source, replace_once):
    old = """        if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
        else:
            expect(s, w, @hepta.hia.program.v8@)"""
    new = """        if get(w, 8) == @hepta.hia.program.syscall.v1@:
            put(w, 200, 9)
            expect(s, w, @hepta.hia.program.syscall.v1@)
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
    if op == @x86.syscall.dispatch_user@:
        return 62""")
    source = replace_once(source,
        "    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:",
        """    if op == @x86.syscall.dispatch_user@:
        return syscall_capture_instruction(s, w, n, t)
    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:""")
    anchor = "def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:"
    source = replace_once(source, anchor, anchor + """
    if get(w, 200) == 10:
        return syscall_capture_export(o, w, record)""")
    return source + LOWERING


LOWERING = r'''
def syscall_capture_reg(o:mutbuf, w:mutbuf, opcode:u64, source:u64, target:u64) -> u64:
    emit(o, w, 0x48)
    emit(o, w, opcode)
    emit(o, w, 0xc0 + source * 8 + target)
    return 0

def syscall_capture_imm(o:mutbuf, w:mutbuf, opcode:u64, extension:u64, reg:u64, value:u64, size:u64) -> u64:
    emit(o, w, 0x48)
    emit(o, w, opcode)
    emit(o, w, 0xc0 + extension * 8 + reg)
    emit_bytes(o, w, value, size)
    return 0

def syscall_capture_guard(o:mutbuf, w:mutbuf, condition:u64) -> u64:
    emit(o, w, 0x70 + condition)
    emit(o, w, 2)
    emit(o, w, 0x0f)
    emit(o, w, 0x0b)
    return 0

def syscall_capture_stack_reg(o:mutbuf, w:mutbuf, opcode:u64, reg:u64) -> u64:
    if reg >= 8:
        emit(o, w, 0x41)
    emit(o, w, opcode + (reg & 7))
    return 0

def syscall_capture_swapgs(o:mutbuf, w:mutbuf) -> u64:
    emit(o, w, 0x0f)
    emit(o, w, 0x01)
    emit(o, w, 0xf8)
    return 0

def syscall_capture_gs_absolute(o:mutbuf, w:mutbuf, opcode:u64, field:u64, displacement:u64) -> u64:
    # Absolute disp32 requires a no-base SIB, not RIP-relative ModRM 0x05.
    emit(o, w, 0x65)
    if opcode == 0x87:
        emit(o, w, 0x48)
    emit(o, w, opcode)
    emit(o, w, 0x04 + field * 8)
    emit(o, w, 0x25)
    emit_bytes(o, w, displacement, 4)
    return 0

def syscall_capture_selector(o:mutbuf, w:mutbuf, segment:u64, selector:u64) -> u64:
    emit(o, w, 0x66)
    emit(o, w, 0x8c)
    emit(o, w, 0xc2 + segment * 8)
    emit(o, w, 0x66)
    emit(o, w, 0x83)
    emit(o, w, 0xfa)
    emit(o, w, selector)
    syscall_capture_guard(o, w, 4)
    return 0

def syscall_capture_frame_check(o:mutbuf, w:mutbuf) -> u64:
    # Full geometry before a frame read. Mapping/ownership are external.
    syscall_capture_reg(o, w, 0x85, 0, 0)
    syscall_capture_guard(o, w, 5)
    syscall_capture_imm(o, w, 0xf7, 0, 0, 15, 4)
    syscall_capture_guard(o, w, 4)
    syscall_capture_reg(o, w, 0x89, 0, 2)
    syscall_capture_imm(o, w, 0xc1, 5, 2, 47, 1)
    syscall_capture_reg(o, w, 0x85, 2, 2)
    syscall_capture_guard(o, w, 4)
    mem(o, w, 0x8d, 2, 0, 159)
    syscall_capture_imm(o, w, 0xc1, 5, 2, 47, 1)
    syscall_capture_reg(o, w, 0x85, 2, 2)
    syscall_capture_guard(o, w, 4)
    emit(o, w, 0x9c)
    emit(o, w, 0x5a)
    syscall_capture_imm(o, w, 0xf7, 0, 2, 0x200, 4)
    syscall_capture_guard(o, w, 4)
    syscall_capture_selector(o, w, 1, 0x08)
    syscall_capture_selector(o, w, 2, 0x10)
    mem(o, w, 0x8b, 2, 0, 128)
    syscall_capture_imm(o, w, 0x81, 7, 2, 0x43, 4)
    syscall_capture_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 152)
    syscall_capture_imm(o, w, 0x81, 7, 2, 0x3b, 4)
    syscall_capture_guard(o, w, 4)
    offset = 120
    while offset <= 144:
        mem(o, w, 0x8b, 2, 0, offset)
        syscall_capture_reg(o, w, 0x85, 2, 2)
        syscall_capture_guard(o, w, 5)
        syscall_capture_imm(o, w, 0xc1, 5, 2, 47, 1)
        syscall_capture_reg(o, w, 0x85, 2, 2)
        syscall_capture_guard(o, w, 4)
        offset = offset + 24
    mem(o, w, 0x8b, 2, 0, 136)
    syscall_capture_imm(o, w, 0xf7, 0, 2, 0xffdaf028, 4)
    syscall_capture_guard(o, w, 4)
    syscall_capture_imm(o, w, 0x81, 4, 2, 0x202, 4)
    syscall_capture_imm(o, w, 0x81, 7, 2, 0x202, 4)
    syscall_capture_guard(o, w, 4)
    return 0

def syscall_capture_instruction(s:readbuf, w:mutbuf, n:u64, t:u64) -> u64:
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

def syscall_capture_export(o:mutbuf, w:mutbuf, record:u64) -> u64:
    put(w, record + 32, get(w, 56))
    # No GPR or memory access precedes SWAPGS. Trusted GS comes from KGS_BASE.
    syscall_capture_swapgs(o, w)
    # XCHG memory is implicitly locked: this terminal declares atomic.
    syscall_capture_gs_absolute(o, w, 0x87, 4, 8)
    # SYSCALL supplies no hardware stack frame. Synthesize it before GPRs.
    emit(o, w, 0x6a)
    emit(o, w, 0x3b)
    syscall_capture_gs_absolute(o, w, 0xff, 6, 8)
    syscall_capture_stack_reg(o, w, 0x50, 11)
    emit(o, w, 0x6a)
    emit(o, w, 0x43)
    syscall_capture_stack_reg(o, w, 0x50, 1)
    syscall_capture_stack_reg(o, w, 0x50, 0)
    syscall_capture_stack_reg(o, w, 0x50, 3)
    syscall_capture_stack_reg(o, w, 0x50, 1)
    syscall_capture_stack_reg(o, w, 0x50, 2)
    syscall_capture_stack_reg(o, w, 0x50, 6)
    syscall_capture_stack_reg(o, w, 0x50, 7)
    syscall_capture_stack_reg(o, w, 0x50, 5)
    reg = 8
    while reg <= 15:
        syscall_capture_stack_reg(o, w, 0x50, reg)
        reg = reg + 1
    # Saved user R11/DF are already in both their architectural frame slots.
    emit(o, w, 0xfc)
    syscall_capture_reg(o, w, 0x89, 4, 0)
    syscall_capture_frame_check(o, w)
    syscall_capture_reg(o, w, 0x89, 0, 7)
    emit(o, w, 0xb9)
    emit_bytes(o, w, 0xc0000101, 4)
    emit(o, w, 0x0f)
    emit(o, w, 0x32)
    syscall_capture_imm(o, w, 0xc1, 4, 2, 32, 1)
    syscall_capture_reg(o, w, 0x09, 2, 0)
    syscall_capture_reg(o, w, 0x85, 0, 0)
    syscall_capture_guard(o, w, 5)
    syscall_capture_imm(o, w, 0xf7, 0, 0, 7, 4)
    syscall_capture_guard(o, w, 4)
    syscall_capture_reg(o, w, 0x89, 0, 2)
    syscall_capture_imm(o, w, 0xc1, 5, 2, 47, 1)
    syscall_capture_reg(o, w, 0x85, 2, 2)
    syscall_capture_guard(o, w, 4)
    mem(o, w, 0x8d, 2, 0, 15)
    syscall_capture_imm(o, w, 0xc1, 5, 2, 47, 1)
    syscall_capture_reg(o, w, 0x85, 2, 2)
    syscall_capture_guard(o, w, 4)
    # Restore the original kernel top before invoking the trusted callback.
    mem(o, w, 0x8d, 2, 7, 160)
    mem(o, w, 0x89, 2, 0, 8)
    mem(o, w, 0x8b, 0, 0, 0)
    syscall_capture_reg(o, w, 0x85, 0, 0)
    syscall_capture_guard(o, w, 5)
    syscall_capture_reg(o, w, 0x89, 0, 2)
    syscall_capture_imm(o, w, 0xc1, 5, 2, 47, 1)
    syscall_capture_reg(o, w, 0x85, 2, 2)
    syscall_capture_guard(o, w, 4)
    syscall_capture_imm(o, w, 0x83, 4, 4, 0xf0, 1)
    emit(o, w, 0xff)
    emit(o, w, 0xd0)
    syscall_capture_frame_check(o, w)
    syscall_capture_reg(o, w, 0x89, 0, 4)
    reg = 15
    while reg >= 8:
        syscall_capture_stack_reg(o, w, 0x58, reg)
        reg = reg - 1
    syscall_capture_stack_reg(o, w, 0x58, 5)
    syscall_capture_stack_reg(o, w, 0x58, 7)
    syscall_capture_stack_reg(o, w, 0x58, 6)
    syscall_capture_stack_reg(o, w, 0x58, 2)
    syscall_capture_stack_reg(o, w, 0x58, 1)
    syscall_capture_stack_reg(o, w, 0x58, 3)
    syscall_capture_stack_reg(o, w, 0x58, 0)
    syscall_capture_swapgs(o, w)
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


# Independent GNU-as specification, never read by the native compiler.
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
cmpw $0x08,%dx
guard je
movw %ss,%dx
cmpw $0x10,%dx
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
leaq 15(%rax),%rdx
shrq $47,%rdx
testq %rdx,%rdx
guard jz
leaq 160(%rdi),%rdx
movq %rdx,8(%rax)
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
.global syscall_capture_oracle
syscall_capture_oracle:
swapgs
xchgq %rsp,%gs:8
pushq $0x3b
pushq %gs:8
pushq %r11
pushq $0x43
pushq %rcx
''' + "".join(f"pushq %{r}\n" for r in _REGISTERS) +
    "cld\nmovq %rsp,%rax\n" + _CHECK + _DISPATCH + _CHECK +
    "movq %rax,%rsp\n" + "".join(f"popq %{r}\n" for r in reversed(_REGISTERS)) +
    "swapgs\niretq\nud2\n")

