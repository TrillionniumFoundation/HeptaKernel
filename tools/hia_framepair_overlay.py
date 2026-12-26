#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Return an HIA callback's checked frame or diagnostic in RAX and its action in RDX."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_framevector_overlay as vector

PROFILE = "hepta.hia.program.framepair.v1"
COMPILER_PROFILE = "hepta.hia.framepair-compiler.v1"


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = vector.source(gen, byte_author, bridge=bridge)
    if not bridge:
        once = vector.ingress.boot.base.once
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 25)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 27)\n")
        # Only function zero may produce a pair. Never let that function
        # become a private callee with a single-slot return area.
        first = text.index("def read_result_types(")
        head, tail = text[:first], text[first:]
        text = head + once(tail, "(get(w, 200) == 9 and count >= 1)",
                           "(get(w, 200) == 9 and (count >= 2 or (get(w, 72) != 0 and count >= 1)))")
        call = "                fb = FBASE + x * FSTRIDE\n                require_effects(w, get(w, fb + 176))"
        text = once(text, call, """                if get(w, 200) == 9 and x == 0:
                    return fail(w, 24)
""" + call)
        text = once(text, """        if get(w, fb + 184) > 1:
            return fail(w, 68)""", """        if get(w, 200) == 9:
            if f != 0 or get(w, 648) != 1 or get(w, fb + 184) != 2 or get(w, fb + 192) != 1 or get(w, fb + 200) != 1:
                return fail(w, 68)
        else:
            if get(w, fb + 184) > 1:
                return fail(w, 68)""")
        # Encode both u64 result types in the export descriptor. Imported
        # signatures and private result slot widths are unchanged.
        result = "        result = get(w, f + 32)\n        effect = get(w, f + 176)"
        text = once(text, result, result + """
        if get(w, 200) == 9:
            result = result + get(w, f + 200) * 4294967296""")
        first = text.index("def view_export_wrapper(")
        head, tail = text[:first], text[first:]
        tag = "        normalize(o, w, get(w, fb + 32))"
        text = head + once(tail, tag, tag + """
        if get(w, 200) == 9:
            mem(o, w, 139, 2, 5, 18446744073709551568)""")
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(vector.ingress, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIAFPW01", SECTION=".hia.2abi", CONTRACT=27, source=source):
        vector.ingress.main()
