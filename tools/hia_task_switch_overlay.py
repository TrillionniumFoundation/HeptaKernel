# SPDX-License-Identifier: GPL-2.0-only
"""Author a standalone, two-argument cooperative task switch in Core HIA."""
from unittest.mock import patch

PROFILE = "hepta.hia.program.taskctx.v1"
WORD = "x86.task.switch"
CAPACITY = 10500


def extend(source, once):
    selector = """        if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
        else:
            expect(s, w, @hepta.hia.program.v8@)"""
    source = once(source, selector, """        if get(w, 8) == @hepta.hia.program.taskctx.v1@:
            put(w, 200, 9)
            expect(s, w, @hepta.hia.program.taskctx.v1@)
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
    if op == @x86.task.switch@:
        return 30""")
    marker = "    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_frame_slab@:"
    source = once(source, marker, """    if op == @x86.task.switch@:
        return task_switch_instruction(s, w, n, t, a, b, at, bt)
""" + marker)
    wrapper = "def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:"
    return once(source, wrapper, wrapper + """
    if get(w, 200) == 10:
        return task_switch_export(o, w, record)""") + BODY


BODY = r"""
def task_switch_instruction(s:readbuf, w:mutbuf, n:u64, t:u64, a:u64, b:u64, at:u64, bt:u64) -> u64:
    if get(w, 200) != 9 or n != 2 or t != 0 or get(w, 288) != 0:
        return fail(w, 65)
    if get(w, 72) != 0 or get(w, 88) != 0 or get(w, 112) != 1 or get(w, 648) != 1:
        return fail(w, 65)
    if get(w, FBASE + 24) != 2 or get(w, FBASE + 184) != 0 or get(w, FBASE + 176) != 30:
        return fail(w, 65)
    if a != 0 or b != 1 or at != 1 or bt != 1:
        return fail(w, 65)
    expect(s, w, 10)
    if get(w, 8) != @ret@:
        return fail(w, 65)
    if get(w, 40) != 0:
        return 0
    put(w, 200, 10)
    return 0

def task_switch_export(o:mutbuf, w:mutbuf, record:u64) -> u64:
    put(w, record + 32, get(w, 56))
    # Save the six SysV callee-saved GPRs in inactive_task_frame order.
    emit(o, w, 0x55)
    emit(o, w, 0x53)
    reg = 12
    while reg <= 15:
        emit(o, w, 0x41)
        emit(o, w, 0x50 + reg - 8)
        reg = reg + 1
    # *previous = RSP, RSP = next. No access to the outgoing stack follows.
    mem(o, w, 0x89, 4, 7, 0)
    emit(o, w, 0x48)
    emit(o, w, 0x89)
    emit(o, w, 0xf4)
    reg = 15
    while reg >= 12:
        emit(o, w, 0x41)
        emit(o, w, 0x58 + reg - 8)
        reg = reg - 1
    emit(o, w, 0x5b)
    emit(o, w, 0x5d)
    emit(o, w, 0xc3)
    return 0
"""


def candidate(upstream, *, bridge):
    gen = upstream.gen
    original = gen.document

    def document(*args, **kwargs):
        words = dict(gen.W)
        for word in (PROFILE, WORD):
            if word in words or len(word) > 32:
                raise ValueError("token collision or width")
            words[word] = max(words.values()) + 1
        updated = extend(gen.SOURCE, upstream.replace_once)
        with patch.multiple(gen, SOURCE=updated, W=words):
            return original(*args, **kwargs)

    with patch.object(upstream, "CANDIDATE_INSTRUCTIONS", CAPACITY):
        if bridge:
            return upstream.candidate_source()
        with patch.object(gen, "document", document):
            return upstream.candidate_source()
