# SPDX-License-Identifier: GPL-2.0-only
"""Author a same-frame CPL0 timer interrupt entry in Core HIA."""
from unittest.mock import patch

PROFILE = "hepta.hia.program.irqclock.v1"
WORD = "x86.irq.timer_frame"
CAPACITY = 11000


def extend(source, once, gate):
    selector = """        if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
        else:
            expect(s, w, @hepta.hia.program.v8@)"""
    source = once(source, selector, """        if get(w, 8) == @hepta.hia.program.irqclock.v1@:
            put(w, 200, 9)
            expect(s, w, @hepta.hia.program.irqclock.v1@)
        else:
""" + "".join("    " + line for line in selector.splitlines(keepends=True)))
    for offset in (232, 640):
        source = once(source, f"        if get(w, 200) == 1 and get(w, {offset}) != 1:",
                      f"        if (get(w, 200) == 1 or get(w, 200) == 9) and get(w, {offset}) != 1:")
    source = once(source, """        if token == @privilege@ or token == @atomic@:
            if get(w, 200) != 1:""", """        if token == @privilege@ or token == @atomic@:
            if get(w, 200) != 1 and get(w, 200) != 9:""")
    source = once(source, "        if get(w, 200) >= 2:", """        if get(w, 200) == 9:
            fail(w, 65)
        if get(w, 200) >= 2:""")
    effects = "def instruction_effects(op:u64) -> u64:"
    source = once(source, effects, effects + """
    if op == @x86.irq.timer_frame@:
        return 30""")
    marker = "    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:"
    source = once(source, marker, """    if op == @x86.irq.timer_frame@:
        return timer_irq_instruction(s, w, n, t)
""" + marker)
    wrapper = "def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:"
    return once(source, wrapper, wrapper + """
    if get(w, 200) == 10:
        return timer_irq_export(o, w, record)""") + BODY + emit_gate(gate)


BODY = r"""
def timer_irq_instruction(s:readbuf, w:mutbuf, n:u64, t:u64) -> u64:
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

def timer_irq_export(o:mutbuf, w:mutbuf, record:u64) -> u64:
    put(w, record + 32, get(w, 56))
"""


def emit_gate(gate):
    # The hardware frame may carry RF. Accept it only here, require IF
    # in the interrupted frame and keep the other flag checks intact.
    old = bytes.fromhex("48f7c228f5ffff74020f0b")
    allowed = bytes.fromhex("48f7c228f5feff74020f0b")
    required = bytes.fromhex("48f7c20002000075020f0b")

    def flags(body):
        if body.count(old) != 1:
            raise ValueError("unexpected saved flags check")
        return body.replace(old, allowed + required)

    # Preserve the admitted frame in callee-saved R12 across dispatch.
    # Returning any other frame traps before the second set of checks.
    if not gate.DISPATCH.endswith(bytes.fromhex("ffd0")):
        raise ValueError("dispatch shape changed")
    fragments = (gate.SAVE, flags(gate.PRECHECK), gate.DISPATCH[:-2],
                 bytes.fromhex("4989fc ffd0 4c39e0 7402 0f0b"),
                 flags(gate.frame.ENCODING))
    result = []
    for part in fragments:
        for off in range(0, len(part), 8):
            chunk = part[off:off+8]
            value = int.from_bytes(chunk, "little")
            result.append(f"    emit_bytes(o, w, {value}, {len(chunk)})")
    result.extend(("    put(w, record + 40, get(w, 56) - get(w, record + 32))", "    return 0"))
    return "\n".join(result) + "\n"


def candidate(upstream, *, bridge):
    gen = upstream.gen
    original = gen.document

    def document(*args, **kwargs):
        words = dict(gen.W)
        for word in (PROFILE, WORD):
            if word in words or len(word) > 32:
                raise ValueError("token collision or width")
            words[word] = max(words.values()) + 1
        updated = extend(gen.SOURCE, upstream.replace_once, upstream.kernel_irq)
        with patch.multiple(gen, SOURCE=updated, W=words):
            return original(*args, **kwargs)

    with patch.object(upstream, "CANDIDATE_INSTRUCTIONS", CAPACITY):
        if bridge:
            return upstream.candidate_source()
        with patch.object(gen, "document", document):
            return upstream.candidate_source()
