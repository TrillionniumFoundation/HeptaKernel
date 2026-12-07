"""Independent CPL3 page-fault capture and selected-frame return in Core HIA.

The separately bootstrapped native compiler emits instruction fields itself.
The GNU-as mnemonic oracle is qualification input only. The TSS RSP0 stack
must already be mapped, exclusive and sufficiently large before any PUSH.
No nested fault, NMI, SMP or arbitrary kernel-entry contract is implied.
"""
from __future__ import annotations
from unittest.mock import patch

PROFILE = "hepta.hia.program.pf-user.v1"
WORD = "x86.pf.dispatch_user"
EFFECTS = ("privilege", "read", "write", "trap")
ALLOWED_FLAGS = 0x250FD7
REQUIRED_FLAGS = 0x202
RAW_REQUIRED_FLAGS = 0x10202
INSTRUCTION_CAPACITY = 11000


def extend_source(source, replace_once):
    old = """        if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
        else:
            expect(s, w, @hepta.hia.program.v8@)"""
    new = """        if get(w, 8) == @hepta.hia.program.pf-user.v1@:
            put(w, 200, 9)
            expect(s, w, @hepta.hia.program.pf-user.v1@)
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
    if op == @x86.pf.dispatch_user@:
        return 30""")
    source = replace_once(source,
        "    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:",
        """    if op == @x86.pf.dispatch_user@:
        return pf_user_instruction(s, w, n, t)
    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:""")
    anchor = "def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:"
    source = replace_once(source, anchor, anchor + """
    if get(w, 200) == 10:
        return pf_user_export(o, w, record)""")
    return source + LOWERING


LOWERING = r'''
def pf_user_reg(o:mutbuf, w:mutbuf, opcode:u64, source:u64, target:u64) -> u64:
    emit(o, w, 0x48)
    emit(o, w, opcode)
    emit(o, w, 0xc0 + source * 8 + target)
    return 0

def pf_user_imm(o:mutbuf, w:mutbuf, opcode:u64, extension:u64, reg:u64, value:u64, size:u64) -> u64:
    emit(o, w, 0x48)
    emit(o, w, opcode)
    emit(o, w, 0xc0 + extension * 8 + reg)
    emit_bytes(o, w, value, size)
    return 0

def pf_user_guard(o:mutbuf, w:mutbuf, condition:u64) -> u64:
    emit(o, w, 0x70 + condition)
    emit(o, w, 2)
    emit(o, w, 0x0f)
    emit(o, w, 0x0b)
    return 0

def pf_user_stack_reg(o:mutbuf, w:mutbuf, opcode:u64, reg:u64) -> u64:
    if reg >= 8:
        emit(o, w, 0x41)
    emit(o, w, opcode + (reg & 7))
    return 0

def pf_user_selector(o:mutbuf, w:mutbuf, segment:u64, selector:u64) -> u64:
    emit(o, w, 0x66)
    emit(o, w, 0x8c)
    emit(o, w, 0xc2 + segment * 8)
    emit(o, w, 0x66)
    emit(o, w, 0x83)
    emit(o, w, 0xfa)
    emit(o, w, selector)
    pf_user_guard(o, w, 4)
    return 0

def pf_user_geometry(o:mutbuf, w:mutbuf, last:u64) -> u64:
    pf_user_reg(o, w, 0x85, 0, 0)
    pf_user_guard(o, w, 5)
    pf_user_imm(o, w, 0xf7, 0, 0, 15, 4)
    pf_user_guard(o, w, 4)
    pf_user_reg(o, w, 0x89, 0, 2)
    pf_user_imm(o, w, 0xc1, 5, 2, 47, 1)
    pf_user_reg(o, w, 0x85, 2, 2)
    pf_user_guard(o, w, 4)
    mem(o, w, 0x8d, 2, 0, last)
    pf_user_imm(o, w, 0xc1, 5, 2, 47, 1)
    pf_user_reg(o, w, 0x85, 2, 2)
    pf_user_guard(o, w, 4)
    return 0

def pf_user_caller(o:mutbuf, w:mutbuf) -> u64:
    emit(o, w, 0x9c)
    emit(o, w, 0x5a)
    pf_user_imm(o, w, 0xf7, 0, 2, 0x200, 4)
    pf_user_guard(o, w, 4)
    pf_user_selector(o, w, 1, 0x18)
    pf_user_selector(o, w, 2, 0)
    return 0

def pf_user_saved(o:mutbuf, w:mutbuf, delta:u64, required:u64) -> u64:
    mem(o, w, 0x8b, 2, 0, 128 + delta)
    pf_user_imm(o, w, 0x81, 7, 2, 0x43, 4)
    pf_user_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 152 + delta)
    pf_user_imm(o, w, 0x81, 7, 2, 0x3b, 4)
    pf_user_guard(o, w, 4)
    offset = 120
    while offset <= 144:
        mem(o, w, 0x8b, 2, 0, offset + delta)
        pf_user_reg(o, w, 0x85, 2, 2)
        pf_user_guard(o, w, 5)
        pf_user_imm(o, w, 0xc1, 5, 2, 47, 1)
        pf_user_reg(o, w, 0x85, 2, 2)
        pf_user_guard(o, w, 4)
        offset = offset + 24
    # Same allowed user flags as the frozen user-frame contract. A hardware
    # page fault additionally requires its saved RF bit on the incoming path.
    mem(o, w, 0x8b, 2, 0, 136 + delta)
    pf_user_imm(o, w, 0xf7, 0, 2, 0xffdaf028, 4)
    pf_user_guard(o, w, 4)
    pf_user_imm(o, w, 0x81, 4, 2, required, 4)
    pf_user_imm(o, w, 0x81, 7, 2, required, 4)
    pf_user_guard(o, w, 4)
    return 0

def pf_user_raw_check(o:mutbuf, w:mutbuf) -> u64:
    pf_user_geometry(o, w, 175)
    pf_user_caller(o, w)
    pf_user_saved(o, w, 16, 0x10202)
    # Admit only P/W/U/I bits, and require the actual user-access bit.
    mem(o, w, 0x8b, 2, 0, 128)
    pf_user_imm(o, w, 0xf7, 0, 2, 0xffffffe8, 4)
    pf_user_guard(o, w, 4)
    pf_user_imm(o, w, 0xf7, 0, 2, 4, 4)
    pf_user_guard(o, w, 5)
    mem(o, w, 0x8b, 2, 0, 0)
    pf_user_imm(o, w, 0xc1, 5, 2, 47, 1)
    pf_user_reg(o, w, 0x85, 2, 2)
    pf_user_guard(o, w, 4)
    return 0

def pf_user_frame_check(o:mutbuf, w:mutbuf) -> u64:
    pf_user_geometry(o, w, 159)
    pf_user_caller(o, w)
    pf_user_saved(o, w, 0, 0x202)
    return 0

def pf_user_swapgs(o:mutbuf, w:mutbuf) -> u64:
    emit(o, w, 0x0f)
    emit(o, w, 0x01)
    emit(o, w, 0xf8)
    return 0

def pf_user_instruction(s:readbuf, w:mutbuf, n:u64, t:u64) -> u64:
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

def pf_user_export(o:mutbuf, w:mutbuf, record:u64) -> u64:
    put(w, record + 32, get(w, 56))
    # The CPU has already selected the trusted TSS/IST stack and pushed
    # SS,RSP,RFLAGS,CS,RIP,error. Save every GPR before using a scratch.
    pf_user_stack_reg(o, w, 0x50, 0)
    pf_user_stack_reg(o, w, 0x50, 3)
    pf_user_stack_reg(o, w, 0x50, 1)
    pf_user_stack_reg(o, w, 0x50, 2)
    pf_user_stack_reg(o, w, 0x50, 6)
    pf_user_stack_reg(o, w, 0x50, 7)
    pf_user_stack_reg(o, w, 0x50, 5)
    reg = 8
    while reg <= 15:
        pf_user_stack_reg(o, w, 0x50, reg)
        reg = reg + 1
    # Capture CR2 before any callback or other potentially faulting payload.
    emit(o, w, 0x0f)
    emit(o, w, 0x20)
    emit(o, w, 0xd0)
    pf_user_stack_reg(o, w, 0x50, 0)
    emit(o, w, 0xfc)
    pf_user_reg(o, w, 0x89, 4, 0)
    pf_user_raw_check(o, w)
    pf_user_reg(o, w, 0x89, 0, 7)
    # Only a verified CPL3 frame reaches the GS exchange. No earlier memory
    # reference depends on the user's active GS base.
    pf_user_swapgs(o, w)
    emit(o, w, 0xb9)
    emit_bytes(o, w, 0xc0000101, 4)
    emit(o, w, 0x0f)
    emit(o, w, 0x32)
    pf_user_imm(o, w, 0xc1, 4, 2, 32, 1)
    pf_user_reg(o, w, 0x09, 2, 0)
    pf_user_reg(o, w, 0x85, 0, 0)
    pf_user_guard(o, w, 5)
    pf_user_imm(o, w, 0xf7, 0, 0, 7, 4)
    pf_user_guard(o, w, 4)
    pf_user_reg(o, w, 0x89, 0, 2)
    pf_user_imm(o, w, 0xc1, 5, 2, 47, 1)
    pf_user_reg(o, w, 0x85, 2, 2)
    pf_user_guard(o, w, 4)
    mem(o, w, 0x8d, 2, 0, 7)
    pf_user_imm(o, w, 0xc1, 5, 2, 47, 1)
    pf_user_reg(o, w, 0x85, 2, 2)
    pf_user_guard(o, w, 4)
    mem(o, w, 0x8b, 0, 0, 0)
    pf_user_reg(o, w, 0x85, 0, 0)
    pf_user_guard(o, w, 5)
    pf_user_reg(o, w, 0x89, 0, 2)
    pf_user_imm(o, w, 0xc1, 5, 2, 47, 1)
    pf_user_reg(o, w, 0x85, 2, 2)
    pf_user_guard(o, w, 4)
    pf_user_imm(o, w, 0x83, 4, 4, 0xf0, 1)
    emit(o, w, 0xff)
    emit(o, w, 0xd0)
    pf_user_frame_check(o, w)
    pf_user_reg(o, w, 0x89, 0, 4)
    reg = 15
    while reg >= 8:
        pf_user_stack_reg(o, w, 0x58, reg)
        reg = reg - 1
    pf_user_stack_reg(o, w, 0x58, 5)
    pf_user_stack_reg(o, w, 0x58, 7)
    pf_user_stack_reg(o, w, 0x58, 6)
    pf_user_stack_reg(o, w, 0x58, 2)
    pf_user_stack_reg(o, w, 0x58, 1)
    pf_user_stack_reg(o, w, 0x58, 3)
    pf_user_stack_reg(o, w, 0x58, 0)
    pf_user_swapgs(o, w)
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

# Independent GNU-as semantic specification. Never used to supply implementation bytes.
_GEOMETRY = r"""
testq %rax,%rax
guard jnz
testq $15,%rax
guard jz
movq %rax,%rdx
shrq $47,%rdx
testq %rdx,%rdx
guard jz
leaq {last}(%rax),%rdx
shrq $47,%rdx
testq %rdx,%rdx
guard jz
"""
_CALLER = r"""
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
"""
_SAVED = r"""
movq {cs}(%rax),%rdx
cmpq $0x43,%rdx
guard je
movq {ss}(%rax),%rdx
cmpq $0x3b,%rdx
guard je
movq {rip}(%rax),%rdx
testq %rdx,%rdx
guard jnz
shrq $47,%rdx
testq %rdx,%rdx
guard jz
movq {rsp}(%rax),%rdx
testq %rdx,%rdx
guard jnz
shrq $47,%rdx
testq %rdx,%rdx
guard jz
movq {flags}(%rax),%rdx
testq $-2428888,%rdx
guard jz
andq ${required},%rdx
cmpq ${required},%rdx
guard je
"""
_RAW = r"""
movq 128(%rax),%rdx
testq $-24,%rdx
guard jz
testq $4,%rdx
guard jnz
movq (%rax),%rdx
shrq $47,%rdx
testq %rdx,%rdx
guard jz
"""
_DISPATCH = r"""
movq %rax,%rdi
swapgs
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
leaq 7(%rax),%rdx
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
"""
_REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
              "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
def _check(delta, last, required):
    return (_GEOMETRY.format(last=last)+_CALLER+
            _SAVED.format(cs=128+delta,ss=152+delta,rip=120+delta,rsp=144+delta,flags=136+delta,required=required))
ORACLE = (r""".text
.macro guard condition
\condition 1f
ud2
1:
.endm
.global pf_user_oracle
pf_user_oracle:
""" + "".join(f"pushq %{r}\n" for r in _REGISTERS) +
    "movq %cr2,%rax\npushq %rax\ncld\nmovq %rsp,%rax\n"+
    _check(16,175,RAW_REQUIRED_FLAGS)+_RAW+_DISPATCH+_check(0,159,REQUIRED_FLAGS)+
    "movq %rax,%rsp\n"+"".join(f"popq %{r}\n" for r in reversed(_REGISTERS))+
    "swapgs\niretq\nud2\n")
