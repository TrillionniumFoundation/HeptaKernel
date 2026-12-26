#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Lower the stop export from a read-only view vector and two live scalars."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_faultcall_overlay as fault

PROFILE = "hepta.hia.program.stopvector.v1"
COMPILER_PROFILE = "hepta.hia.stopvec-compiler.v1"
base_source = fault.source


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = base_source(gen, byte_author, bridge=bridge)
    if not bridge:
        once = fault.boot.base.once
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 22)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 26)\n")
        check = "            view_signature(w, fb + 48, get(w, fb + 24))"
        text = once(text, check, """            if get(w, 200) == 9:
                if get(w, fb + 24) != 4 or get(w, fb + 48) != 7 or get(w, fb + 56) != 7 or get(w, fb + 64) != 1 or get(w, fb + 72) != 1:
                    return fail(w, 83)
            else:
                view_signature(w, fb + 48, get(w, fb + 24))""")
        # The vector in RDI holds the two mutable views. Preserve the
        # diagnostic and source tag as distinct full-width inputs in RSI/RDX.
        marker = "def view_from_register(o:mutbuf, w:mutbuf, lane:u64) -> u64:\n"
        text = once(text, marker, marker + """    if get(w, 200) == 9:
        if lane < 4:
            mem(o, w, 139, 0, 7, lane * 8)
            return 0
        if lane == 4:
            emit_bytes(o, w, 15763784, 3)
            return 0
        if lane == 5:
            emit_bytes(o, w, 13666632, 3)
            return 0
        return fail(w, 83)
""")
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(fault, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIASVW01", SECTION=".hia.habi", CONTRACT=26, source=source):
        fault.main()
