"""Separate bounded CPL0 copy/exception profile, authored as Core HIA.

The Python author produces Core compiler source. Native successor compilers
encode every target instruction and every relative label themselves. There is
no target assembler, C implementation, byte-patched object, or borrowed view of
unmapped user memory. The two exported entries share immutable native labels.
"""
from __future__ import annotations

from unittest.mock import patch

PROFILE = "hepta.hia.program.user-copy.v1"
COPY_WORD = "x86.user.copy_return"
PF_WORD = "x86.pf.dispatch_copy"
EFFECTS = ("privilege", "read", "write", "trap")
CONTEXT_BYTES = 256
MAGIC = 0x3159504F43554B48  # HKUCOPY1, little endian
ENTRY_FLAGS = 0x2008D7
FAULT_FLAGS = ENTRY_FLAGS | 0x50000
INSTRUCTION_CAPACITY = 12288
BLOCK_CAPACITY = 2304
RELOCATION_CAPACITY = 18432
# Separate, explicitly checked scratch reservation in the 2 MiB compiler work
# region. Existing compiler tables must finish below this interval.
PRIVATE_BASE = 1966080
PRIVATE_END = PRIVATE_BASE + 64


def extend_source(source, replace_once):
    old = """        if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
        else:
            expect(s, w, @hepta.hia.program.v8@)"""
    new = """        if get(w, 8) == @hepta.hia.program.user-copy.v1@:
            put(w, 200, 9)
            expect(s, w, @hepta.hia.program.user-copy.v1@)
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
            if get(w, 200) != 1 and get(w, 200) != 9 and get(w, 200) != 10:""")
    old = """        if get(w, 200) >= 2:
            if get(w, 64) != 1 or get(w, 80) != 1 or get(w, 112) != 1 or get(w, 648) != 1:
                fail(w, 65)"""
    new = """        if get(w, 200) == 9 or get(w, 200) == 10:
            fail(w, 65)
        if get(w, 200) == 11:
            if get(w, 64) != 2 or get(w, 80) != 2 or get(w, 112) != 2 or get(w, 648) != 2:
                fail(w, 65)
        else:
            if get(w, 200) >= 2:
                if get(w, 64) != 1 or get(w, 80) != 1 or get(w, 112) != 1 or get(w, 648) != 1:
                    fail(w, 65)"""
    source = replace_once(source, old, new)
    source = replace_once(source, "def instruction_effects(op:u64) -> u64:",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.user.copy_return@ or op == @x86.pf.dispatch_copy@:
        return 30""")
    source = replace_once(source,
        "    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:",
        """    if op == @x86.user.copy_return@ or op == @x86.pf.dispatch_copy@:
        return uc_instruction(s, w, op, n, t)
    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:""")
    anchor = "def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:"
    source = replace_once(source, anchor, anchor + """
    if get(w, 200) == 11:
        if get(w, record + 24) == 0:
            return uc_copy_export(o, w, record)
        if get(w, record + 24) == 1:
            return uc_pf_export(o, w, record)
        return fail(w, 65)""")
    anchor = "def exports_finish(s:readbuf, o:mutbuf, w:mutbuf) -> u64:"
    source = replace_once(source, anchor, anchor + f"""
    if get(w, 200) == 11:
        put(w, {PRIVATE_BASE + 32}, 0)""")
    return source + LOWERING


COMMON = r'''
def uc_reg(o:mutbuf, w:mutbuf, opcode:u64, source:u64, target:u64) -> u64:
    emit(o, w, 0x48 + ((source >> 3) << 2) + (target >> 3))
    emit(o, w, opcode)
    emit(o, w, 0xc0 + (source & 7) * 8 + (target & 7))
    return 0

def uc_imm(o:mutbuf, w:mutbuf, extension:u64, target:u64, value:u64) -> u64:
    emit(o, w, 0x48 + (target >> 3))
    emit(o, w, 0x81)
    emit(o, w, 0xc0 + extension * 8 + (target & 7))
    emit_bytes(o, w, value, 4)
    return 0

def uc_shift(o:mutbuf, w:mutbuf, extension:u64, target:u64, amount:u64) -> u64:
    emit(o, w, 0x48 + (target >> 3))
    emit(o, w, 0xc1)
    emit(o, w, 0xc0 + extension * 8 + (target & 7))
    emit(o, w, amount)
    return 0

def uc_const(o:mutbuf, w:mutbuf, target:u64, value:u64) -> u64:
    emit(o, w, 0x48 + (target >> 3))
    emit(o, w, 0xb8 + (target & 7))
    emit8(o, w, value)
    return 0

def uc_mem(o:mutbuf, w:mutbuf, opcode:u64, reg:u64, base:u64, displacement:u64) -> u64:
    emit(o, w, 0x48 + ((reg >> 3) << 2) + (base >> 3))
    emit(o, w, opcode)
    emit(o, w, 0x80 + (reg & 7) * 8 + (base & 7))
    if (base & 7) == 4:
        emit(o, w, 0x24)
    emit_bytes(o, w, displacement, 4)
    return 0

def uc_byte(o:mutbuf, w:mutbuf, writing:u64, base:u64) -> u64:
    # Only AL/EAX is the byte register. R8 is the current user address and R9
    # the current stage address. Explicit REX.B, no hidden address computation.
    emit(o, w, 0x40 + (base >> 3))
    if writing == 0:
        emit(o, w, 0x0f)
        emit(o, w, 0xb6)
    else:
        emit(o, w, 0x88)
    emit(o, w, base & 7)
    return 0

def uc_stack(o:mutbuf, w:mutbuf, pop:u64, reg:u64) -> u64:
    if reg >= 8:
        emit(o, w, 0x41)
    emit(o, w, 0x50 + pop * 8 + (reg & 7))
    return 0

def uc_cr(o:mutbuf, w:mutbuf, cr:u64, target:u64) -> u64:
    if target >= 8:
        emit(o, w, 0x41)
    emit(o, w, 0x0f)
    emit(o, w, 0x20)
    emit(o, w, 0xc0 + cr * 8 + (target & 7))
    return 0

def uc_segment(o:mutbuf, w:mutbuf, segment:u64, target:u64) -> u64:
    uc_const(o, w, target, 0)
    emit(o, w, 0x66)
    if target >= 8:
        emit(o, w, 0x41)
    emit(o, w, 0x8c)
    emit(o, w, 0xc0 + segment * 8 + (target & 7))
    return 0

def uc_jump(o:mutbuf, w:mutbuf, condition:u64) -> u64:
    if condition == 16:
        emit(o, w, 0xe9)
    else:
        emit(o, w, 0x0f)
        emit(o, w, 0x80 + condition)
    at = get(w, 56)
    emit_bytes(o, w, 0, 4)
    return at

def uc_lea(o:mutbuf, w:mutbuf, target:u64) -> u64:
    emit(o, w, 0x48 + ((target >> 3) << 2))
    emit(o, w, 0x8d)
    emit(o, w, 5 + (target & 7) * 8)
    at = get(w, 56)
    emit_bytes(o, w, 0, 4)
    return at

def uc_patch(o:mutbuf, w:mutbuf, at:u64, target:u64) -> u64:
    if get(w, 48) == 2:
        write4(o, at, target - at - 4)
    return 0

def uc_restore(o:mutbuf, w:mutbuf) -> u64:
    emit(o, w, 0x9d)
    uc_stack(o, w, 1, 15)
    uc_stack(o, w, 1, 14)
    uc_stack(o, w, 1, 13)
    uc_stack(o, w, 1, 12)
    uc_stack(o, w, 1, 5)
    uc_stack(o, w, 1, 3)
    emit(o, w, 0xc3)
    return 0

def uc_guard(o:mutbuf, w:mutbuf, condition:u64, fault:u64) -> u64:
    emit(o, w, 0x70 + condition)
    if fault == 0:
        emit(o, w, 22)
        uc_const(o, w, 0, 18446744073709551615)
        uc_restore(o, w)
    else:
        emit(o, w, 2)
        emit(o, w, 0x0f)
        emit(o, w, 0x0b)
    return 0

def uc_ac(o:mutbuf, w:mutbuf, setting:u64, mode:u64) -> u64:
    uc_reg(o, w, 0x85, mode, mode)
    emit(o, w, 0x74)
    emit(o, w, 3)
    emit(o, w, 0x0f)
    emit(o, w, 0x01)
    emit(o, w, 0xca + setting)
    return 0

def uc_instruction(s:readbuf, w:mutbuf, op:u64, n:u64, t:u64) -> u64:
    if t != 0 or get(w, 288) != 0 or get(w, 648) != 2:
        return fail(w, 65)
    if op == @x86.user.copy_return@:
        if get(w, 200) != 9 or n != 4 or get(w, 72) != 0 or get(w, 88) != 0 or get(w, 112) != 1:
            return fail(w, 65)
        if get(w, FBASE + 24) != 4 or get(w, FBASE + 184) != 1 or get(w, FBASE + 32) != 1 or get(w, FBASE + 176) != 30:
            return fail(w, 65)
        i = 0
        while i < 4:
            if get(w, ARGS + i * 8) != i or variable(w, i) != 1:
                return fail(w, 65)
            i = i + 1
        put(w, 200, 10)
    else:
        if get(w, 200) != 10 or n != 0 or get(w, 72) != 1 or get(w, 88) != 1 or get(w, 112) != 2:
            return fail(w, 65)
        if get(w, FBASE + FSTRIDE + 24) != 0 or get(w, FBASE + FSTRIDE + 184) != 0 or get(w, FBASE + FSTRIDE + 176) != 30:
            return fail(w, 65)
        put(w, 200, 11)
    expect(s, w, 10)
    if get(w, 8) != @trap@:
        return fail(w, 65)
    return 0
'''


class _Code:
    """Author Core emitter calls, never assemble or encode target text here."""
    def __init__(self, name, params="", guard="0"):
        self.lines = [f"def {name}(o:mutbuf, w:mutbuf{params}) -> u64:"]
        self.fixups = []
        self.serial = 0
        self.guard_kind = guard

    def line(self, text):
        self.lines.append("    " + text)

    def call(self, name, *args):
        self.line(f"{name}(o, w" + "".join(f", {a}" for a in args) + ")")

    def op(self, *bytes_):
        for value in bytes_:
            self.line(f"emit(o, w, {value})")

    def mov(self, dst, src): self.call("uc_reg", 0x89, src, dst)
    def const(self, dst, value): self.call("uc_const", dst, value)
    def load(self, dst, base, offset=0): self.call("uc_mem", 0x8B, dst, base, offset)
    def store(self, base, offset, src): self.call("uc_mem", 0x89, src, base, offset)
    def imm(self, ext, dst, value): self.call("uc_imm", ext, dst, value)
    def add(self, dst, src): self.call("uc_reg", 0x01, src, dst)
    def band(self, dst, src): self.call("uc_reg", 0x21, src, dst)
    def cmp(self, a, b): self.call("uc_reg", 0x39, b, a)
    def test(self, reg): self.call("uc_reg", 0x85, reg, reg)
    def guard(self, cc): self.call("uc_guard", cc, self.guard_kind)
    def shift(self, dst, bits): self.call("uc_shift", 5, dst, bits)
    def label(self, name): self.line(f"{name} = get(w, 56)")

    def jump(self, cc, target):
        name = "patch_" + str(self.serial); self.serial += 1
        self.line(f"{name} = uc_jump(o, w, {cc})")
        self.fixups.append((name, target))

    def rip(self, dst, target):
        name = "patch_" + str(self.serial); self.serial += 1
        self.line(f"{name} = uc_lea(o, w, {dst})")
        self.fixups.append((name, target))

    def end(self):
        for at, target in self.fixups:
            self.call("uc_patch", at, target)
        self.line("return 0")
        return "\n".join(self.lines) + "\n\n"


def _cpu():
    c = _Code("uc_cpu", ", fault:u64", "fault")
    # Save/check original flags in the copy entry; the PF entry clears AC first.
    c.call("uc_segment", 1, 0)
    c.imm(4, 0, 0xFFEF); c.imm(7, 0, 8); c.guard(4)
    c.call("uc_segment", 2, 0)
    c.imm(4, 0, 0xFFEF); c.test(0); c.guard(4)
    c.call("uc_segment", 5, 0); c.test(0); c.guard(4)
    c.call("uc_cr", 0, 0); c.const(2, 0x80010001)
    c.band(0, 2); c.cmp(0, 2); c.guard(4)
    c.call("uc_cr", 4, 0)
    c.imm(4, 0, 0x31020); c.imm(7, 0, 0x20); c.guard(4)
    c.const(1, 0xC0000080); c.op(0x0F, 0x32)
    c.imm(4, 0, 0xD00); c.imm(7, 0, 0xD00); c.guard(4)
    c.const(1, 0x1B); c.op(0x0F, 0x32)
    c.imm(4, 0, 0x100); c.imm(7, 0, 0x100); c.guard(4)
    return c.end()


def _context():
    c = _Code("uc_context", ", ctx:u64, fault:u64", "fault")
    # No payload before pointer geometry and the independent live GS identity.
    c.test("ctx"); c.guard(5)
    c.mov(0, "ctx"); c.imm(4, 0, 7); c.test(0); c.guard(4)
    c.const(9, 1 << 47); c.mov(0, "ctx"); c.imm(0, 0, 256); c.guard(3)
    c.cmp(0, 9); c.guard(6)
    c.const(1, 0xC0000101); c.op(0x0F, 0x32)
    c.call("uc_shift", 4, 2, 32); c.call("uc_reg", 0x09, 2, 0)
    c.cmp(0, "ctx"); c.guard(4)
    c.load(0, "ctx", 0); c.const(2, MAGIC); c.cmp(0, 2); c.guard(4)
    c.load(0, "ctx", 8); c.imm(7, 0, 1); c.guard(4)
    c.call("uc_cr", 3, 0); c.load(2, "ctx", 16); c.cmp(0, 2); c.guard(4)
    c.load(0, "ctx", 104); c.test(0); c.guard(5)
    # Every registered interval is nonempty, page aligned, and lower canonical.
    for lo, hi, size in ((24, 32, 8192), (40, 48, 4096), (56, 64, None), (112, 120, None)):
        c.load(0, "ctx", lo); c.load(2, "ctx", hi)
        c.test(0); c.guard(5); c.cmp(0, 2); c.guard(2)
        c.cmp(2, 9); c.guard(6)
        c.mov(8, 0); c.call("uc_reg", 0x09, 2, 8)
        c.imm(4, 8, 4095); c.test(8); c.guard(4)
        if size is not None:
            c.imm(0, 0, size); c.cmp(0, 2); c.guard(4)
    # Complete virtual interval exclusion, including the page-table aliases.
    intervals = [(None, None), (24, 32), (40, 48), (56, 64), (112, 120)]
    for i, (a, b) in enumerate(intervals):
        for d, e in intervals[i + 1:]:
            if a is None:
                c.mov(0, "ctx"); c.mov(2, "ctx"); c.imm(0, 2, 256)
            else:
                c.load(0, "ctx", a); c.load(2, "ctx", b)
            c.load(8, "ctx", d); c.load(10, "ctx", e)
            c.cmp(2, 8); skip = f"separate_{i}_{d}"; c.jump(6, skip)
            c.cmp(0, 10); c.guard(3); c.label(skip)
    return c.end()


def _walk():
    c = _Code("uc_walk", ", shift:u64, leaf:u64")
    # Native RAX holds a physical table base in the immutable identity alias.
    c.load(2, 12, 112); c.cmp(0, 2); c.guard(3)
    c.mov(2, 0); c.imm(0, 2, 4096); c.load(9, 12, 120)
    c.cmp(2, 9); c.guard(6)
    c.mov(2, 7); c.call("uc_shift", 5, 2, "shift")
    c.imm(4, 2, 511); c.call("uc_shift", 4, 2, 3)
    c.add(0, 2); c.load(0, 0)
    c.line("if leaf == 0:")
    before = len(c.lines)
    c.mov(2, 0); c.imm(4, 2, 0x85); c.imm(7, 2, 5); c.guard(4)
    c.const(2, 0xFFFFFFFFFF000); c.band(0, 2)
    for i in range(before, len(c.lines)): c.lines[i] = "    " + c.lines[i]
    c.line("else:")
    before = len(c.lines)
    c.imm(4, 0, 5); c.imm(7, 0, 1); c.guard(5)
    for i in range(before, len(c.lines)): c.lines[i] = "    " + c.lines[i]
    return c.end()


def _copy():
    c = _Code("uc_copy_export", ", record:u64")
    c.line("put(w, record + 32, get(w, 56))")
    c.op(0x9C); c.call("uc_stack", 1, 11)
    for reg in (3, 5, 12, 13, 14, 15): c.call("uc_stack", 0, reg)
    c.call("uc_stack", 0, 11)
    c.mov(12, 7); c.mov(13, 6); c.mov(14, 2); c.mov(15, 1)
    c.mov(0, 11); c.const(2, ((1 << 64) - 1) ^ ENTRY_FLAGS)
    c.band(0, 2); c.test(0); c.guard(4)
    c.call("uc_cpu", 0)
    c.call("uc_context", 12, 0)
    c.load(0, 12, 128); c.test(0); c.guard(4)
    c.imm(7, 15, 1); c.guard(6)
    c.imm(7, 14, 4096); c.guard(6)
    c.load(0, 12, 24); c.cmp(13, 0); c.guard(3)
    c.mov(2, 13); c.add(2, 14); c.guard(3)  # no unsigned wrap
    c.load(0, 12, 32); c.cmp(2, 0); c.guard(6)
    c.const(0, 1 << 47); c.cmp(13, 0); c.guard(2)
    c.load(0, 12, 56); c.imm(0, 0, 512); c.cmp(4, 0); c.guard(3)
    c.mov(0, 4); c.imm(0, 0, 64); c.load(2, 12, 64); c.cmp(0, 2); c.guard(6)
    for offset, label in ((72, "read_fault"), (80, "read_fixup"), (88, "write_fault"), (96, "write_fixup")):
        c.rip(0, label); c.load(2, 12, offset); c.cmp(0, 2); c.guard(4)
    c.test(14); c.jump(4, "arm")
    # All touched page ownership is admitted before any copied prefix exists.
    c.mov(7, 13)
    for query in range(2):
        c.call("uc_cr", 3, 0); c.const(2, 0xFFFFFFFFFF000); c.band(0, 2)
        for shift, leaf in ((39, 0), (30, 0), (21, 0), (12, 1)):
            c.call("uc_walk", shift, leaf)
        if query == 0:
            c.mov(7, 13); c.add(7, 14); c.imm(5, 7, 1)
    c.label("arm")
    c.const(0, 0)
    for offset in (168, 184, 192, 200, 208, 224, 232, 240, 248): c.store(12, offset, 0)
    c.load(0, 12, 104); c.store(12, 136, 0)
    c.store(12, 144, 15); c.store(12, 152, 13); c.store(12, 160, 14)
    c.load(0, 4); c.store(12, 176, 0)
    c.call("uc_cr", 4, 10); c.imm(4, 10, 0x200000); c.store(12, 216, 10)
    c.load(3, 12, 40); c.const(5, 0)
    c.const(0, 1); c.store(12, 128, 0)  # active is the final arm store
    c.test(15); c.jump(5, "write_loop")
    for kind in ("read", "write"):
        c.label(kind + "_loop")
        c.cmp(5, 14); c.jump(3, "complete")
        c.mov(8, 13); c.add(8, 5); c.mov(9, 3); c.add(9, 5)
        if kind == "write": c.call("uc_byte", 0, 9)
        c.call("uc_ac", 1, 10)
        c.label(kind + "_fault")
        c.call("uc_byte", int(kind == "write"), 8)
        c.call("uc_ac", 0, 10)
        if kind == "read": c.call("uc_byte", 1, 9)
        c.imm(0, 5, 1); c.store(12, 168, 5)
        c.jump(16, kind + "_loop")
    for kind in ("read", "write"):
        c.label(kind + "_fixup")
        c.call("uc_ac", 0, 10)
        c.jump(16, "complete")
    c.label("complete")
    c.const(0, 0); c.store(12, 136, 0); c.store(12, 128, 0)
    c.mov(0, 5); c.call("uc_restore")
    for slot, label in enumerate(("read_fault", "read_fixup", "write_fault", "write_fixup")):
        c.line(f"put(w, {PRIVATE_BASE + slot * 8}, {label})")
    c.line(f"put(w, {PRIVATE_BASE + 32}, 1)")
    c.line("put(w, record + 40, get(w, 56) - get(w, record + 32))")
    return c.end()


def _pf():
    c = _Code("uc_pf_export", ", record:u64", "1")
    c.line(f"if get(w, {PRIVATE_BASE + 32}) != 1:")
    c.line("    return fail(w, 65)")
    c.line("put(w, record + 32, get(w, 56))")
    for reg in (0, 3, 1, 2, 6, 7, 5, *range(8, 16)): c.call("uc_stack", 0, reg)
    c.call("uc_cr", 2, 0); c.call("uc_stack", 0, 0)
    c.mov(12, 4)  # stable raw pointer retained at every rejection UD2
    c.call("uc_cr", 4, 10); c.imm(4, 10, 0x200000); c.call("uc_ac", 0, 10)
    c.op(0xFC)
    c.op(0x9C); c.call("uc_stack", 1, 0)
    c.const(2, ((1 << 64) - 1) ^ ENTRY_FLAGS); c.band(0, 2); c.test(0); c.guard(4)
    c.call("uc_cpu", 1)
    c.const(1, 0xC0000101); c.op(0x0F, 0x32)
    c.call("uc_shift", 4, 2, 32); c.call("uc_reg", 0x09, 2, 0); c.mov(13, 0)
    c.call("uc_context", 13, 1)
    c.load(0, 13, 128); c.imm(7, 0, 1); c.guard(4)
    c.load(0, 13, 104); c.load(2, 13, 136); c.cmp(0, 2); c.guard(4)
    c.load(0, 13, 184); c.test(0); c.guard(4)
    c.load(0, 13, 56); c.cmp(12, 0); c.guard(3)
    c.mov(0, 12); c.imm(0, 0, 176); c.load(2, 13, 64); c.cmp(0, 2); c.guard(6)
    c.load(2, 12, 160); c.mov(8, 2); c.imm(4, 8, 0xFFFFFFF0)
    c.cmp(0, 8); c.guard(4)  # IST0 rounded hardware stack relation
    c.imm(4, 2, 7); c.test(2); c.guard(4)
    c.load(0, 12, 144); c.imm(4, 0, 0xFFFFFFEF); c.imm(7, 0, 8); c.guard(4)
    c.load(0, 12, 168); c.imm(7, 0, 0x10); c.guard(4)
    c.load(0, 12, 152); c.const(2, ((1 << 64) - 1) ^ FAULT_FLAGS)
    c.band(0, 2); c.test(0); c.guard(4)
    c.load(0, 12, 152); c.imm(4, 0, 0x10002); c.imm(7, 0, 0x10002); c.guard(4)
    c.call("uc_cr", 4, 0); c.imm(4, 0, 0x200000)
    c.load(2, 13, 216); c.cmp(0, 2); c.guard(4)
    c.shift(0, 3); c.load(2, 12, 152); c.imm(4, 2, 0x40000); c.cmp(0, 2); c.guard(4)
    c.load(14, 13, 144); c.imm(7, 14, 1); c.guard(6)
    c.load(15, 13, 168); c.load(0, 13, 160); c.cmp(15, 0); c.guard(2)
    c.imm(7, 0, 4096); c.guard(6)
    c.load(0, 13, 152); c.load(2, 13, 24); c.cmp(0, 2); c.guard(3)
    c.add(0, 15); c.guard(3); c.load(2, 13, 32); c.cmp(0, 2); c.guard(2)
    c.load(2, 12, 0); c.cmp(0, 2); c.guard(4)
    # Bind actual in-flight registers to the admitted lease and exact cursor.
    for frame_offset, context_offset in ((8, 144), (16, 160), (24, 152), (48, 216), (72, 168), (112, 40)):
        c.load(0, 12, frame_offset); c.load(2, 13, context_offset); c.cmp(0, 2); c.guard(4)
    c.load(0, 12, 32); c.cmp(0, 13); c.guard(4)
    c.load(0, 12, 64); c.load(2, 12, 0); c.cmp(0, 2); c.guard(4)
    c.load(0, 13, 40); c.add(0, 15); c.load(2, 12, 56); c.cmp(0, 2); c.guard(4)
    c.load(0, 12, 128); c.imm(4, 0, 0xFFFFFFFC); c.test(0); c.guard(4)
    c.load(0, 12, 128); c.imm(4, 0, 2); c.mov(2, 14); c.call("uc_shift", 4, 2, 1)
    c.cmp(0, 2); c.guard(4)
    # Static registration and actual RIP are compared to immutable labels in
    # this same native object. A context-supplied jump target is never used.
    for slot, offset in enumerate((72, 80, 88, 96)):
        c.rip(0, f"get(w, {PRIVATE_BASE + slot * 8})")
        c.load(2, 13, offset); c.cmp(0, 2); c.guard(4)
    c.test(14); c.jump(5, "write_pair")
    c.rip(0, f"get(w, {PRIVATE_BASE})")
    c.load(2, 12, 136); c.cmp(0, 2); c.guard(4)
    c.rip(11, f"get(w, {PRIVATE_BASE + 8})"); c.jump(16, "publish")
    c.label("write_pair")
    c.rip(0, f"get(w, {PRIVATE_BASE + 16})")
    c.load(2, 12, 136); c.cmp(0, 2); c.guard(4)
    c.rip(11, f"get(w, {PRIVATE_BASE + 24})")
    c.label("publish")
    # Every admission condition precedes every state/frame publication.
    c.load(0, 12, 0); c.store(13, 192, 0)
    c.load(0, 12, 128); c.store(13, 200, 0)
    c.store(13, 208, 12)
    c.load(0, 12, 136); c.store(13, 224, 0)
    c.load(0, 12, 152); c.store(13, 232, 0)
    c.load(0, 12, 160); c.store(13, 240, 0)
    c.store(13, 248, 11); c.const(0, 1); c.store(13, 184, 0)
    c.store(12, 136, 11)
    c.mov(4, 12); c.imm(0, 4, 8)
    for reg in (*range(15, 7, -1), 5, 7, 6, 2, 1, 3, 0): c.call("uc_stack", 1, reg)
    c.imm(0, 4, 8); c.op(0x48, 0xCF, 0x0F, 0x0B)
    c.line("put(w, record + 40, get(w, 56) - get(w, record + 32))")
    return c.end()


LOWERING = COMMON + _cpu() + _context() + _walk() + _copy() + _pf()


def candidate_source(upstream):
    gen = upstream.gen
    original_document = gen.document

    def document(*args, **kwargs):
        words = dict(gen.W)
        for word in (PROFILE, COPY_WORD, PF_WORD):
            if word in words or len(word) > 32:
                raise ValueError("extension token is not fresh and bounded")
            words[word] = max(words.values()) + 1
        source = extend_source(gen.SOURCE, upstream.replace_once)
        with patch.multiple(gen, SOURCE=source, W=words):
            return original_document(*args, **kwargs)

    with patch.object(gen, "document", document), patch.multiple(
            upstream, CANDIDATE_INSTRUCTIONS=INSTRUCTION_CAPACITY,
            CANDIDATE_BLOCKS=BLOCK_CAPACITY,
            CANDIDATE_RELOCATIONS=RELOCATION_CAPACITY):
        _, _, intervals, _ = upstream.candidate_layout()
        if max(stop for _, _, stop in intervals) > PRIVATE_BASE or PRIVATE_END > upstream.CANDIDATE_WORKSPACE:
            raise ValueError("copy-label scratch overlaps a compiler table")
        return upstream.candidate_source()


def program():
    return (f"hia-asm.v1 {PROFILE} selfhost_elf\n"
            "exports(native_user_copy,native_pf_copy)\n"
            "fn native_user_copy(context:u64,user:u64,count:u64,direction:u64) -> (u64) effects(privilege,read,write,trap) entry(start)\n"
            "block start(context:u64,user:u64,count:u64,direction:u64)\n"
            f"  _ = {COPY_WORD}(context,user,count,direction)\n"
            "  trap user\nend\n"
            "fn native_pf_copy() -> () effects(privilege,read,write,trap) entry(start)\n"
            "block start()\n"
            f"  _ = {PF_WORD}()\n"
            "  trap user\nend\n").encode()
