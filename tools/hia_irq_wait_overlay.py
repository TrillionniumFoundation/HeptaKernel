# SPDX-License-Identifier: GPL-2.0-only
"""Add a privileged, zero-argument interrupt wait to the opt-in kernel compiler."""
from unittest.mock import patch

PROFILE = "hepta.hia.program.kernel-tlb.v1"
WORD = "x86.irq.wait"
INSTRUCTION_CAPACITY = 11000


def candidate_source(upstream):
    gen = upstream.gen
    original_document = gen.document

    def document(*args, **kwargs):
        words = dict(gen.W)
        if WORD in words:
            raise ValueError("interrupt wait token already defined")
        words[WORD] = max(words.values()) + 1
        anchor = "    if op >= @x86.irq.disable@ and op <= @x86.irq.enable@:"
        body = """    if op == @x86.irq.wait@:
        if get(w, 200) != 1 or (n | t | get(w, 288)) != 0:
            return fail(w, 65)
        expect(s, w, 10)
        if get(w, 40) != 0:
            return 0
        # Interrupts must already be disabled. The instruction after STI
        # is HLT, then CLI runs immediately on normal resumption.
        emit(o, w, 251)
        emit(o, w, 244)
        emit(o, w, 250)
        return 0
"""
        source = upstream.replace_once(gen.SOURCE, anchor, body + anchor)
        effects = "def instruction_effects(op:u64) -> u64:"
        source = upstream.replace_once(source, effects, effects + """
    if op == @x86.irq.wait@:
        return 24""")
        with patch.multiple(gen, SOURCE=source, W=words):
            return original_document(*args, **kwargs)

    with patch.object(gen, "document", document), patch.object(
            upstream, "CANDIDATE_INSTRUCTIONS", INSTRUCTION_CAPACITY):
        return upstream.candidate_source()


def program():
    return f"""hia-asm.v1 {PROFILE} selfhost_elf
exports(f0)
fn f0() -> () effects(privilege,trap) entry(start)
block start()
  _ = {WORD}()
  ret()
end
""".encode()
