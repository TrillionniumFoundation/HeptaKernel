#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Admit a long-mode boot entry with a pinned stack and a linked root slot."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_boottail_overlay as tail

PROFILE = "hepta.hia.program.bootroot.v1"
COMPILER_PROFILE = "hepta.hia.bootroot-compiler.v1"
# GDT data selector, stack top, address of the loader request pointer,
# and the byte distance from that request to the sixteen boot words.
DATA, STACK, SLOT, VECTOR = 16, 4444160, 4195008, 192


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = tail.source(gen, byte_author, bridge=bridge)
    if bridge:
        return text, words, mapping, rows
    once = tail.pair.vector.flow.pipeline.boot.base.once
    text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 31)\n",
                "    if get(w, 200) == 9:\n        emit8(o, w, 35)\n")
    assert "bootroot" not in words
    words["bootroot"] = max(words.values()) + 1
    start = text.index("def link_read_imports(")
    end = text.index("\ndef ", start + 4)
    marker = "        account_nodes(w, 2)\n"
    fields = ["        expect(s, w, @bootroot@)", "        adjacent(w)", "        expect(s, w, 40)",
              "        mismatch = 0"]
    for index, expected in enumerate((DATA, STACK, SLOT, VECTOR)):
        assert 0 < expected < 1 << 31
        if index:
            fields.append("        expect(s, w, 44)")
        fields.append(f"        mismatch = mismatch | (expect(s, w, 259) ^ {expected})")
    fields.extend(("        expect(s, w, 41)", "        expect(s, w, 10)", "        account_nodes(w, 5)",
                   "        if mismatch != 0:", "            return fail(w, 85)"))
    text = text[:start] + once(text[start:end], marker, marker + "\n".join(fields) + "\n") + text[end:]
    # Inline the only view_from_register call, bounded by the existing
    # fixed 16-lane loop. This also keeps the self-host within 2048 blocks.
    start = text.index("def view_from_register(")
    end = text.index("def view_link_call(", start)
    text = text[:start] + text[end:]
    text = once(text, "    while lane < 16:\n        view_from_register(o, w, lane)\n",
                "    while lane < 16:\n        mem(o, w, 139, 0, 7, lane * 8)\n")
    assert "view_from_register(" not in text
    start = text.index("def view_export_wrapper(")
    marker = "    put(w, record + 32, get(w, 56))\n"
    # The processor has already selected CS through a protected-mode
    # far jump. Reload DS/ES/SS, zero-extend ESP into RSP immediately
    # after MOV SS, then load the linked request through the absolute
    # slot. No incoming GPR or native caller return word is assumed.
    entry = [
        f"    emit_bytes(o, w, {0xb866 | DATA << 16}, 4)",  # MOV AX, selector
        f"    emit_bytes(o, w, {0xd88e}, 2)",  # MOV DS, AX
        f"    emit_bytes(o, w, {0xc08e}, 2)",  # MOV ES, AX
        f"    emit_bytes(o, w, {0xd08e}, 2)",  # MOV SS, AX
        "    emit(o, w, 188)", f"    emit4(o, w, {STACK})",  # MOV ESP, stack
        f"    emit_bytes(o, w, {0x253c8b48}, 4)", f"    emit4(o, w, {SLOT})",  # MOV RDI, [slot]
        f"    emit_bytes(o, w, {0xc78148}, 3)", f"    emit4(o, w, {VECTOR})",  # ADD RDI, offset
    ]
    text = text[:start] + once(text[start:], marker, marker + "\n".join(entry) + "\n")
    return text, words, mapping, rows


if __name__ == "__main__":
    flow = tail.pair.vector.flow
    with patch.multiple(flow.pipeline, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIABRW01", SECTION=".hia.Aabi", CONTRACT=35,
                        IMPORTS={**flow.IMPORTS, tail.STOP: (7, 7, 1, 1)},
                        EFFECTS={**flow.EFFECTS, tail.STOP: 30}, source=source):
        flow.pipeline.main()
