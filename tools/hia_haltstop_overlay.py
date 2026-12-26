#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile an aligned, non-returning stop entry for an x86-64 jump."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_stopvector_overlay as vector
from hia_halt_export import halt_export

PROFILE = "hepta.hia.program.haltstop.v1"
COMPILER_PROFILE = "hepta.hia.haltstop-compiler.v1"


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = vector.source(gen, byte_author, bridge=bridge)
    if not bridge:
        once = vector.fault.boot.base.once
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 26)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 30)\n")
        text = halt_export(text, once, words)
        # No exported result, no ordinary return and no internal call to the
        # entry. Private helpers retain the ordinary HIA call convention.
        ret = "    if get(w, 8) == @ret@:\n"
        text = once(text, ret, ret + """        if get(w, 200) == 9 and get(w, 72) == 0:
            return fail(w, 68)
""")
        call = "                fb = FBASE + x * FSTRIDE\n                require_effects(w, get(w, fb + 176))"
        text = once(text, call, """                if get(w, 200) == 9 and x == 0:
                    return fail(w, 24)
""" + call)
        marker = "        if get(w, fb + 184) > 1:"
        text = once(text, marker, """        if get(w, 200) == 9:
            if f != 0 or get(w, 648) != 1 or get(w, fb + 184) != 0:
                return fail(w, 68)
""" + marker)
        # The incoming stack is aligned. Push RBP and reserve 144 bytes,
        # leaving RSP at 8 mod 16 on the tail edge to the private body.
        # Save RAX and RDX before loading the four view words from RDI.
        # No caller return address or wrapper epilogue exists.
        i = text.index("def view_export_wrapper(")
        head, body = text[:i], text[i:]
        marker = "    emit4(o, w, frame_size)\n"
        text = head + once(body, marker, """    if get(w, 200) == 9:
        emit4(o, w, 144)
        mem(o, w, 137, 0, 5, 0 - 104)
        mem(o, w, 137, 2, 5, 0 - 88)
        lane = 0
        while lane < 4:
            view_from_register(o, w, lane)
            mem(o, w, 137, 0, 5, 0 - 136 + lane * 8)
            lane = lane + 1
        mem(o, w, 141, 7, 5, 0 - 136)
        mem(o, w, 141, 6, 5, 0 - 72)
        emit(o, w, 233)
        relocation(o, w, 1, f)
        put(w, record + 40, get(w, 56) - get(w, record + 32))
        return 0
""" + marker)
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(vector.fault, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIAHSW01", SECTION=".hia.5abi", CONTRACT=30, source=source):
        vector.fault.main()
