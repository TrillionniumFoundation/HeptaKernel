"""Native fixed-window user-copy with exact-site supervisor #PF recovery.

Raw ABI: RDI=user, RSI=resident kernel, RDX=count<=4096, RCX=direction
(0 from user, 1 to user, 2 query native #PF address). RAX=prefix or negative
EINVAL/EFAULT. User interval [0x600000,0x602000); kernel data is resident,
physically disjoint, and outside this interval. Query and copy use the same
virtual code alias. One BSP, IF0, four-level paging, WP1, SMAP0, mapped stacks.
Nested faults, NMIs, concurrency and general process ownership remain open.
The compiler emits instruction fields in Core HIA; the independent GNU-as
oracle is qualification input and never supplies implementation bytes.
"""
from __future__ import annotations
from unittest.mock import patch

PROFILE = "hepta.hia.program.usercopy.v1"
WORD = "x86.usercopy.checked"
EFFECTS = ("privilege", "read", "write", "trap")
ALLOWED_FLAGS = 0x10CD7
REQUIRED_FLAGS = 0x10002
USER_BASE = 0x600000
USER_LIMIT = 0x602000
MAX_COUNT = 4096
INSTRUCTION_CAPACITY = 11000


def extend_source(source, replace_once):
    old = """        if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
        else:
            expect(s, w, @hepta.hia.program.v8@)"""
    new = """        if get(w, 8) == @hepta.hia.program.usercopy.v1@:
            put(w, 200, 9)
            expect(s, w, @hepta.hia.program.usercopy.v1@)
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
    if op == @x86.usercopy.checked@:
        return 30""")
    source = replace_once(source,
        "    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:",
        """    if op == @x86.usercopy.checked@:
        return usercopy_instruction(s, w, n, t)
    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:""")
    anchor = "def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:"
    source = replace_once(source, anchor, anchor + """
    if get(w, 200) == 10:
        return usercopy_export(o, w, record)""")
    return source + LOWERING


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


LOWERING = r'''
def usercopy_reg(o:mutbuf, w:mutbuf, opcode:u64, source:u64, target:u64) -> u64:
    emit(o, w, 0x48 + ((source >> 3) << 2) + (target >> 3))
    emit(o, w, opcode)
    emit(o, w, 0xc0 + (source & 7) * 8 + (target & 7))
    return 0

def usercopy_imm(o:mutbuf, w:mutbuf, opcode:u64, extension:u64, reg:u64, value:u64, size:u64) -> u64:
    emit(o, w, 0x48 + (reg >> 3))
    emit(o, w, opcode)
    emit(o, w, 0xc0 + extension * 8 + (reg & 7))
    emit_bytes(o, w, value, size)
    return 0

def usercopy_guard(o:mutbuf, w:mutbuf, condition:u64) -> u64:
    emit(o, w, 0x70 + condition)
    emit(o, w, 2)
    emit(o, w, 0x0f)
    emit(o, w, 0x0b)
    return 0

def usercopy_stack(o:mutbuf, w:mutbuf, opcode:u64, reg:u64) -> u64:
    if reg >= 8:
        emit(o, w, 0x41)
    emit(o, w, opcode + (reg & 7))
    return 0

def usercopy_jcc(o:mutbuf, w:mutbuf, condition:u64) -> u64:
    emit(o, w, 0x0f)
    emit(o, w, 0x80 + condition)
    at = get(w, 56)
    emit_bytes(o, w, 0, 4)
    return at

def usercopy_jump(o:mutbuf, w:mutbuf) -> u64:
    emit(o, w, 0xe9)
    at = get(w, 56)
    emit_bytes(o, w, 0, 4)
    return at

def usercopy_address(o:mutbuf, w:mutbuf, reg:u64) -> u64:
    emit(o, w, 0x48)
    emit(o, w, 0x8d)
    emit(o, w, 5 + reg * 8)
    at = get(w, 56)
    emit_bytes(o, w, 0, 4)
    return at

def usercopy_fix(o:mutbuf, w:mutbuf, at:u64, target:u64) -> u64:
    if get(w, 48) == 2:
        value = target - at - 4
        i = 0
        while i < 4:
            store(o, at + i, value & 255)
            value = value >> 8
            i = i + 1
    return 0

def usercopy_instruction(s:readbuf, w:mutbuf, n:u64, t:u64) -> u64:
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

def usercopy_export(o:mutbuf, w:mutbuf, record:u64) -> u64:
    put(w, record + 32, get(w, 56))
    usercopy_imm(o, w, 0x83, 7, 1, 2, 1)
    query_branch = usercopy_jcc(o, w, 4)
    usercopy_imm(o, w, 0x83, 7, 1, 1, 1)
    direction_bad = usercopy_jcc(o, w, 7)
    usercopy_imm(o, w, 0x81, 7, 2, 4096, 4)
    count_bad = usercopy_jcc(o, w, 7)
    usercopy_reg(o, w, 0x31, 8, 8)
    usercopy_reg(o, w, 0x85, 2, 2)
    zero_branch = usercopy_jcc(o, w, 4)
    # Numerical confinement prevents access to the low identity kernel arena.
    usercopy_imm(o, w, 0x81, 7, 7, 0x600000, 4)
    user_low = usercopy_jcc(o, w, 2)
    usercopy_imm(o, w, 0x81, 7, 7, 0x602000, 4)
    user_high = usercopy_jcc(o, w, 3)
    usercopy_imm(o, w, 0xc7, 0, 0, 0x602000, 4)
    usercopy_reg(o, w, 0x29, 7, 0)
    usercopy_reg(o, w, 0x39, 0, 2)
    user_end = usercopy_jcc(o, w, 7)
    usercopy_reg(o, w, 0x85, 6, 6)
    kernel_null = usercopy_jcc(o, w, 4)
    usercopy_reg(o, w, 0x89, 6, 0)
    usercopy_imm(o, w, 0xc1, 5, 0, 47, 1)
    usercopy_reg(o, w, 0x85, 0, 0)
    kernel_start = usercopy_jcc(o, w, 5)
    usercopy_reg(o, w, 0x89, 6, 0)
    usercopy_reg(o, w, 0x01, 2, 0)
    usercopy_imm(o, w, 0x83, 5, 0, 1, 1)
    usercopy_reg(o, w, 0x89, 0, 9)
    usercopy_imm(o, w, 0xc1, 5, 0, 47, 1)
    usercopy_reg(o, w, 0x85, 0, 0)
    kernel_end = usercopy_jcc(o, w, 5)
    usercopy_imm(o, w, 0x81, 7, 6, 0x602000, 4)
    kernel_above = usercopy_jcc(o, w, 3)
    usercopy_imm(o, w, 0x81, 7, 9, 0x600000, 4)
    kernel_overlap = usercopy_jcc(o, w, 3)
    admitted = get(w, 56)
    # Check privilege and machine state before either data operand is accessed.
    emit(o, w, 0x66)
    emit(o, w, 0x8c)
    emit(o, w, 0xc8)
    usercopy_imm(o, w, 0xf7, 0, 0, 3, 4)
    usercopy_guard(o, w, 4)
    emit(o, w, 0x9c)
    emit(o, w, 0x58)
    usercopy_imm(o, w, 0xf7, 0, 0, 0xfffff328, 4)
    usercopy_guard(o, w, 4)
    emit(o, w, 0x0f)
    emit(o, w, 0x20)
    emit(o, w, 0xe0)
    usercopy_imm(o, w, 0xf7, 0, 0, 0x201000, 4)
    usercopy_guard(o, w, 4)
    emit(o, w, 0x0f)
    emit(o, w, 0x20)
    emit(o, w, 0xc0)
    usercopy_imm(o, w, 0xf7, 0, 0, 0x10000, 4)
    usercopy_guard(o, w, 5)
    usercopy_reg(o, w, 0x85, 1, 1)
    to_branch = usercopy_jcc(o, w, 5)
    from_loop = get(w, 56)
    usercopy_reg(o, w, 0x39, 2, 8)
    from_done = usercopy_jcc(o, w, 3)
    from_load = get(w, 56)
    emit(o, w, 0x0f)
    emit(o, w, 0xb6)
    emit(o, w, 7)
    emit(o, w, 0x88)
    emit(o, w, 6)
    usercopy_imm(o, w, 0x83, 0, 7, 1, 1)
    usercopy_imm(o, w, 0x83, 0, 6, 1, 1)
    usercopy_imm(o, w, 0x83, 0, 8, 1, 1)
    from_back = usercopy_jump(o, w)
    to_loop = get(w, 56)
    usercopy_reg(o, w, 0x39, 2, 8)
    to_done = usercopy_jcc(o, w, 3)
    emit(o, w, 0x0f)
    emit(o, w, 0xb6)
    emit(o, w, 6)
    to_store = get(w, 56)
    emit(o, w, 0x88)
    emit(o, w, 7)
    usercopy_imm(o, w, 0x83, 0, 7, 1, 1)
    usercopy_imm(o, w, 0x83, 0, 6, 1, 1)
    usercopy_imm(o, w, 0x83, 0, 8, 1, 1)
    to_back = usercopy_jump(o, w)
    fixup = get(w, 56)
    usercopy_reg(o, w, 0x89, 8, 0)
    emit(o, w, 0xc3)
    invalid = get(w, 56)
    usercopy_imm(o, w, 0xc7, 0, 0, 0xffffffea, 4)
    emit(o, w, 0xc3)
    bad_user = get(w, 56)
    usercopy_imm(o, w, 0xc7, 0, 0, 0xfffffff2, 4)
    emit(o, w, 0xc3)
    query = get(w, 56)
    handler_address = usercopy_address(o, w, 0)
    emit(o, w, 0xc3)
    handler = get(w, 56)
    usercopy_recover(o, w, from_load, to_store, fixup)
    usercopy_fix(o, w, query_branch, query)
    usercopy_fix(o, w, direction_bad, invalid)
    usercopy_fix(o, w, count_bad, invalid)
    usercopy_fix(o, w, zero_branch, fixup)
    usercopy_fix(o, w, user_low, bad_user)
    usercopy_fix(o, w, user_high, bad_user)
    usercopy_fix(o, w, user_end, bad_user)
    usercopy_fix(o, w, kernel_null, invalid)
    usercopy_fix(o, w, kernel_start, invalid)
    usercopy_fix(o, w, kernel_end, invalid)
    usercopy_fix(o, w, kernel_above, admitted)
    usercopy_fix(o, w, kernel_overlap, invalid)
    usercopy_fix(o, w, to_branch, to_loop)
    usercopy_fix(o, w, from_done, fixup)
    usercopy_fix(o, w, to_done, fixup)
    usercopy_fix(o, w, from_back, from_loop)
    usercopy_fix(o, w, to_back, to_loop)
    usercopy_fix(o, w, handler_address, handler)
    put(w, record + 40, get(w, 56) - get(w, record + 32))
    return 0

def usercopy_recover(o:mutbuf, w:mutbuf, from_load:u64, to_store:u64, fixup:u64) -> u64:
    # CPU frame is SS,RSP,RFLAGS,CS,RIP,error; save all GPRs before CR2.
    usercopy_stack(o, w, 0x50, 0)
    usercopy_stack(o, w, 0x50, 3)
    usercopy_stack(o, w, 0x50, 1)
    usercopy_stack(o, w, 0x50, 2)
    usercopy_stack(o, w, 0x50, 6)
    usercopy_stack(o, w, 0x50, 7)
    usercopy_stack(o, w, 0x50, 5)
    reg = 8
    while reg <= 15:
        usercopy_stack(o, w, 0x50, reg)
        reg = reg + 1
    usercopy_reg(o, w, 0x89, 4, 0)
    emit(o, w, 0x0f)
    emit(o, w, 0x20)
    emit(o, w, 0xd2)
    mem(o, w, 0x3b, 2, 0, 72)
    usercopy_guard(o, w, 4)
    usercopy_imm(o, w, 0x81, 7, 2, 0x600000, 4)
    usercopy_guard(o, w, 3)
    usercopy_imm(o, w, 0x81, 7, 2, 0x602000, 4)
    usercopy_guard(o, w, 2)
    mem(o, w, 0x8b, 2, 0, 136)
    usercopy_reg(o, w, 0x85, 2, 2)
    usercopy_guard(o, w, 5)
    usercopy_imm(o, w, 0xf7, 0, 2, 3, 4)
    usercopy_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 160)
    usercopy_imm(o, w, 0xf7, 0, 2, 3, 4)
    usercopy_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 144)
    usercopy_imm(o, w, 0xf7, 0, 2, 0xfffef328, 4)
    usercopy_guard(o, w, 4)
    usercopy_imm(o, w, 0x81, 4, 2, 0x10002, 4)
    usercopy_imm(o, w, 0x81, 7, 2, 0x10002, 4)
    usercopy_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 120)
    usercopy_imm(o, w, 0xf7, 0, 2, 0xfffffffc, 4)
    usercopy_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 88)
    usercopy_imm(o, w, 0x81, 7, 2, 4096, 4)
    usercopy_guard(o, w, 6)
    mem(o, w, 0x3b, 2, 0, 56)
    usercopy_guard(o, w, 7)
    from_address = usercopy_address(o, w, 2)
    mem(o, w, 0x3b, 2, 0, 128)
    to_case = usercopy_jcc(o, w, 5)
    mem(o, w, 0x8b, 2, 0, 96)
    usercopy_reg(o, w, 0x85, 2, 2)
    usercopy_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 120)
    usercopy_imm(o, w, 0xf7, 0, 2, 2, 4)
    usercopy_guard(o, w, 4)
    repaired = usercopy_jump(o, w)
    to_start = get(w, 56)
    to_address = usercopy_address(o, w, 2)
    mem(o, w, 0x3b, 2, 0, 128)
    usercopy_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 96)
    usercopy_imm(o, w, 0x83, 7, 2, 1, 1)
    usercopy_guard(o, w, 4)
    mem(o, w, 0x8b, 2, 0, 120)
    usercopy_imm(o, w, 0xf7, 0, 2, 2, 4)
    usercopy_guard(o, w, 5)
    repair_start = get(w, 56)
    fixup_address = usercopy_address(o, w, 2)
    mem(o, w, 0x89, 2, 0, 128)
    reg = 15
    while reg >= 8:
        usercopy_stack(o, w, 0x58, reg)
        reg = reg - 1
    usercopy_stack(o, w, 0x58, 5)
    usercopy_stack(o, w, 0x58, 7)
    usercopy_stack(o, w, 0x58, 6)
    usercopy_stack(o, w, 0x58, 2)
    usercopy_stack(o, w, 0x58, 1)
    usercopy_stack(o, w, 0x58, 3)
    usercopy_stack(o, w, 0x58, 0)
    usercopy_imm(o, w, 0x83, 0, 4, 8, 1)
    emit(o, w, 0x48)
    emit(o, w, 0xcf)
    emit(o, w, 0x0f)
    emit(o, w, 0x0b)
    usercopy_fix(o, w, from_address, from_load)
    usercopy_fix(o, w, to_address, to_store)
    usercopy_fix(o, w, to_case, to_start)
    usercopy_fix(o, w, repaired, repair_start)
    usercopy_fix(o, w, fixup_address, fixup)
    return 0
'''

REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
# Independent mnemonic oracle. The compiler never reads this.
ORACLE = r'''.text
.macro guard condition
\condition 1f
ud2
1:
.endm
.global usercopy_oracle
usercopy_oracle:
cmpq $2,%rcx
je query
cmpq $1,%rcx
ja invalid
cmpq $4096,%rdx
ja invalid
xorq %r8,%r8
testq %rdx,%rdx
jz fixup
cmpq $0x600000,%rdi
jb bad_user
cmpq $0x602000,%rdi
jae bad_user
movq $0x602000,%rax
subq %rdi,%rax
cmpq %rax,%rdx
ja bad_user
testq %rsi,%rsi
jz invalid
movq %rsi,%rax
shrq $47,%rax
testq %rax,%rax
jnz invalid
movq %rsi,%rax
addq %rdx,%rax
subq $1,%rax
movq %rax,%r9
shrq $47,%rax
testq %rax,%rax
jnz invalid
cmpq $0x602000,%rsi
jae admitted
cmpq $0x600000,%r9
jae invalid
admitted:
movw %cs,%ax
testq $3,%rax
guard jz
pushfq
popq %rax
testq $-3288,%rax
guard jz
movq %cr4,%rax
testq $0x201000,%rax
guard jz
movq %cr0,%rax
testq $0x10000,%rax
guard jnz
testq %rcx,%rcx
jnz to_loop
from_loop:
cmpq %rdx,%r8
jae fixup
from_load:
movzbl (%rdi),%eax
from_store:
movb %al,(%rsi)
addq $1,%rdi
addq $1,%rsi
addq $1,%r8
jmp from_loop
to_loop:
cmpq %rdx,%r8
jae fixup
to_load:
movzbl (%rsi),%eax
to_store:
movb %al,(%rdi)
addq $1,%rdi
addq $1,%rsi
addq $1,%r8
jmp to_loop
fixup:
movq %r8,%rax
ret
invalid:
movq $-22,%rax
ret
bad_user:
movq $-14,%rax
ret
query:
leaq pf(%rip),%rax
ret
pf:
''' + "".join(f"pushq %{r}\n" for r in REGISTERS) + r'''
movq %rsp,%rax
movq %cr2,%rdx
cmpq 72(%rax),%rdx
guard je
cmpq $0x600000,%rdx
guard jae
cmpq $0x602000,%rdx
guard jb
movq 136(%rax),%rdx
testq %rdx,%rdx
guard jnz
testq $3,%rdx
guard jz
movq 160(%rax),%rdx
testq $3,%rdx
guard jz
movq 144(%rax),%rdx
testq $-68824,%rdx
guard jz
andq $0x10002,%rdx
cmpq $0x10002,%rdx
guard je
movq 120(%rax),%rdx
testq $-4,%rdx
guard jz
movq 88(%rax),%rdx
cmpq $4096,%rdx
guard jbe
cmpq 56(%rax),%rdx
guard ja
leaq from_load(%rip),%rdx
cmpq 128(%rax),%rdx
jne to_case
movq 96(%rax),%rdx
testq %rdx,%rdx
guard jz
movq 120(%rax),%rdx
testq $2,%rdx
guard jz
jmp repair
to_case:
leaq to_store(%rip),%rdx
cmpq 128(%rax),%rdx
guard je
movq 96(%rax),%rdx
cmpq $1,%rdx
guard je
movq 120(%rax),%rdx
testq $2,%rdx
guard jnz
repair:
leaq fixup(%rip),%rdx
movq %rdx,128(%rax)
''' + "".join(f"popq %{r}\n" for r in reversed(REGISTERS)) + r'''
addq $8,%rsp
iretq
ud2
'''

GUARD_NAMES = (
    "copy-cpl", "copy-flags", "copy-paging", "copy-wp",
    "pf-cr2", "pf-user-low", "pf-user-high", "pf-cs-nonnull", "pf-cs-cpl",
    "pf-ss-cpl", "pf-flags-allowed", "pf-flags-required", "pf-error-allowed",
    "pf-count", "pf-prefix", "pf-from-direction", "pf-from-read", "pf-to-site",
    "pf-to-direction", "pf-to-write",
)
