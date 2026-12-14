"""Author a separate native HIA profile for read-only FS/GS selectors.

The production kernel profile and locks are unchanged. These two operations
read only the visible selector, never a segment base or an MSR. They cannot
implement TLS snapshot authority, selector loading, SWAPGS, or hardware commit.
"""
from __future__ import annotations

from unittest.mock import patch

PROFILE = "hepta.hia.program.kernel-seg.v1"
PREVIOUS_PROFILE = "hepta.hia.program.kernel-tlb.v1"
WORDS = ("x86.fs.selector.read", "x86.gs.selector.read")
INSTRUCTION_CAPACITY = 11000


def extend_source(source, once):
    source = source.replace("@" + PREVIOUS_PROFILE + "@", "@" + PROFILE + "@")
    source = once(source, "def instruction_effects(op:u64) -> u64:",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.fs.selector.read@ or op == @x86.gs.selector.read@:
        return 16""")
    source = once(source,
        "    if op >= @x86.cr0.read@ and op <= @x86.rflags.read@:",
        "    if (op >= @x86.cr0.read@ and op <= @x86.rflags.read@) or op == @x86.fs.selector.read@ or op == @x86.gs.selector.read@:")
    old = """        if op == @x86.rflags.read@:
            # PUSHFQ/POP RAX: transient eight-byte stack use, net zero.
            # Captures the architectural PUSHFQ image at this operation.
            emit_bytes(o, w, 22684, 2)
        else:
            emit_bytes(o, w, 12591119 + (524288 * ((17184 >> (4 * (op - @x86.cr0.read@))) & 15)), 3)"""
    new = """        if op == @x86.fs.selector.read@ or op == @x86.gs.selector.read@:
            # XOR EAX,EAX; MOV AX,FS/GS. The explicit zeroing establishes
            # all upper bits independently of MOV-Sreg upper-bit behavior.
            # No segment register, base, MSR, interrupt state or memory changes.
            emit_bytes(o, w, 49201, 2)
            if op == @x86.fs.selector.read@:
                emit_bytes(o, w, 14716006, 3)
            else:
                emit_bytes(o, w, 15240294, 3)
        else:
            if op == @x86.rflags.read@:
                # PUSHFQ/POP RAX: transient eight-byte stack use, net zero.
                # Captures the architectural PUSHFQ image at this operation.
                emit_bytes(o, w, 22684, 2)
            else:
                emit_bytes(o, w, 12591119 + (524288 * ((17184 >> (4 * (op - @x86.cr0.read@))) & 15)), 3)"""
    return once(source, old, new)


def candidate_source(upstream):
    gen = upstream.gen
    original_document = gen.document

    def document(*args, **kwargs):
        words = dict(gen.W)
        words[PROFILE] = words.pop(PREVIOUS_PROFILE)
        for word in WORDS:
            if word in words or len(word) > 32:
                raise ValueError("selector token must be fresh and bounded")
            words[word] = max(words.values()) + 1
        source = extend_source(gen.SOURCE, upstream.replace_once)
        with patch.multiple(gen, SOURCE=source, W=words):
            return original_document(*args, **kwargs)

    with patch.object(gen, "document", document), \
            patch.object(upstream, "CANDIDATE_INSTRUCTIONS", INSTRUCTION_CAPACITY):
        return upstream.candidate_source()


def program(segment, *, profile=PROFILE, effects="privilege", module="selfhost_elf",
            operation=None, result="u64", exports=True):
    if segment not in ("fs", "gs"):
        raise ValueError(segment)
    op = operation or f"  value:{result} = x86.{segment}.selector.read()\n"
    return (f"hia-asm.v1 {profile} {module}\n" +
            ("exports(f0)\n" if exports else "") +
            f"fn f0() -> ({result}) effects({effects}) entry(start)\n"
            "block start()\n" + op + "  ret(value)\nend\n").encode()
