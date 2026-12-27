#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep the immutable boot views in place through the private HIA entry."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootroot_overlay as root

PROFILE = "hepta.hia.program.bootview.v1"
COMPILER_PROFILE = "hepta.hia.bootview-compiler.v1"


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = root.source(gen, byte_author, bridge=bridge)
    if bridge:
        return text, words, mapping, rows
    once = root.tail.pair.vector.flow.pipeline.boot.base.once
    text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 35)\n",
                "    if get(w, 200) == 9:\n        emit8(o, w, 39)\n")
    assert "bootview" not in words
    words["bootview"] = words.pop("bootroot")
    text = once(text, "@bootroot@", "@bootview@")
    start = text.index("def view_export_wrapper(")
    marker = "    emit4(o, w, 200)\n"
    end = "    emit(o, w, 250)\n"
    # RDI already points at 16 contiguous, read-only words. The private
    # ABI reads them before its first nested call. Reserve just a stop
    # pointer, a disjoint pair of 16-byte results and call alignment.
    original = marker + """    mem(o, w, 141, 0, 7, 168)
    mem(o, w, 137, 0, 5, 0 - 8)
    lane = 0
    while lane < 16:
        mem(o, w, 139, 0, 7, lane * 8)
        mem(o, w, 137, 0, 5, 0 - 200 + lane * 8)
        lane = lane + 1
    mem(o, w, 141, 7, 5, 0 - 200)
    mem(o, w, 141, 6, 5, 0 - 64)
    emit(o, w, 232)
    relocation(o, w, 1, f)
    mem(o, w, 139, 0, 5, 0 - 64)
    mem(o, w, 139, 2, 5, 0 - 48)
""" + end
    resident = """    emit4(o, w, 56)
    mem(o, w, 141, 0, 7, 168)
    mem(o, w, 137, 0, 5, 0 - 8)
    mem(o, w, 141, 6, 5, 0 - 48)
    emit(o, w, 232)
    relocation(o, w, 1, f)
    mem(o, w, 139, 0, 5, 0 - 48)
    mem(o, w, 139, 2, 5, 0 - 32)
""" + end
    return text[:start] + once(text[start:], original, resident), words, mapping, rows


if __name__ == "__main__":
    flow = root.tail.pair.vector.flow
    with patch.multiple(flow.pipeline, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIABVW02", SECTION=".hia.Eabi", CONTRACT=39,
                        IMPORTS={**flow.IMPORTS, root.tail.STOP: (7, 7, 1, 1)},
                        EFFECTS={**flow.EFFECTS, root.tail.STOP: 30}, source=source):
        flow.pipeline.main()
