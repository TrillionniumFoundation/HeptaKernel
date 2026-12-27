#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile a normalized IST1 trap entry into the no-return stop export."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_haltstop_overlay as stop

PROFILE = "hepta.hia.program.faultgate.v1"
COMPILER_PROFILE = "hepta.hia.faultgate-compiler.v1"
# IST top, normalized frame size, runtime view and report receipt view.
GATE = (4460544, 56, 4194416, 512, 4986016, 16)


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = stop.source(gen, byte_author, bridge=bridge)
    if bridge:
        return text, words, mapping, rows
    once = stop.vector.fault.boot.base.once
    text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 30)\n",
                "    if get(w, 200) == 9:\n        emit8(o, w, 33)\n")
    assert "istgate" not in words
    words["istgate"] = max(words.values()) + 1
    start = text.index("def link_read_imports(")
    end = text.index("\ndef ", start + 4)
    marker = "        account_nodes(w, 8 + arity)\n"
    # This compiler profile supports exactly the pinned stack and two
    # resident writable views. Never accept arbitrary addresses or sizes.
    fields = ["    if get(w, 200) == 9:", "        expect(s, w, @istgate@)", "        adjacent(w)",
              "        expect(s, w, 40)"]
    for index, expected in enumerate(GATE):
        if index:
            fields.append("        expect(s, w, 44)")
        fields.extend((f"        if expect(s, w, 259) != {expected}:", "            return fail(w, 85)"))
    fields.extend(("        expect(s, w, 41)", "        expect(s, w, 10)", "        account_nodes(w, 7)"))
    text = text[:start] + once(text[start:end], marker, marker + "\n".join(fields) + "\n") + text[end:]
    # All general registers must survive until pushed. Compare RSP with
    # the unique IST1 normalized top using an immediate, preserving RAX
    # and the frame tag in RDX on the two ordinary stop paths.
    start = text.index("def view_export_wrapper(")
    marker = "    put(w, record + 32, get(w, 56))\n"
    top, frame, *views = GATE
    gate = ["    if get(w, 200) == 9:", "        if get(w, fb + 176) != 30:", "            return fail(w, 85)",
            f"        emit_bytes(o, w, {0xfc8148}, 3)", f"        emit4(o, w, {top - frame})"]
    # CLI and CLD, followed by RAX, RBX, RCX, RDX, RSI, RDI, RBP and
    # R8..R15 in the exact order expected by native fault capture.
    fault = [f"        emit(o, w, {opcode})" for opcode in (0xfa, 0xfc)]
    size = 2
    for reg in (0, 3, 1, 2, 6, 7, 5, *range(8, 16)):
        if reg >= 8:
            fault.append("        emit(o, w, 65)")
            size += 1
        fault.append(f"        emit(o, w, {0x50 + reg % 8})")
        size += 1
    # PUSH imm32 sign-extends. All locked view words are positive i32s.
    # Reuse the reserved control prefix until the wrapper has copied
    # both views and the private body invokes the capture provider.
    for value in reversed(views):
        assert 0 < value < 1 << 31
        fault.extend(("        emit(o, w, 104)", f"        emit4(o, w, {value})"))
        size += 5
    # RDI and RDX point at this prefix. RAX is zero for fault dispatch.
    for opcode, width in ((0xe78948, 3), (0xe28948, 3), (0xc031, 2)):
        fault.append(f"        emit_bytes(o, w, {opcode}, {width})")
        size += width
    assert size < 128
    gate.extend(("        emit(o, w, 117)", f"        emit(o, w, {size})"))
    text = text[:start] + once(text[start:], marker, marker + "\n".join(gate + fault) + "\n")
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(stop.vector.fault, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIAFGW01", SECTION=".hia.8abi", CONTRACT=33, source=source):
        stop.vector.fault.main()
