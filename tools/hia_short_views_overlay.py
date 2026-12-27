#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author HIA payload modes using the short x86 displacement and immediate forms."""
from pathlib import Path
import re
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_link_disjoint_overlay as parent
import hia_edge_overlay as edge

HEADERS = {"link-views": "shortview", "subviews": "shortsub", "disjoint": "shortdis", "edge": "shortedge"}
RUN = re.compile(r"(?m)^( +)emit\(o, w, \d+\)\n(?:\1emit\(o, w, \d+\)\n){1,7}")


def group_emit(match):
    """Use the existing HIA emit_bytes for consecutive fixed octets only.

    This keeps the compiler within its original 10,000-op budget. Dynamic
    operands, targets and relocation emission are never grouped.
    """
    octets = bytes(map(int, re.findall(r"emit\(o, w, (\d+)\)", match[0])))
    assert 2 <= len(octets) <= 8
    value = int.from_bytes(octets, "little")
    return f"{match[1]}emit_bytes(o, w, {value}, {len(octets)})\n"


BASE = edge.source


def source(gen, byte_author):
    text, words, mapping = BASE(gen, byte_author)
    assert not any(token in text for token in ("get(w, 752)", "put(w, 752,", "store(w, 752,"))
    # The shortened encoding is only selected by explicit payload headers.
    # The self-compiler, normal validation and original frame modes stay intact.
    init = "        put(w, 752, 0)\n"
    for old, mode in HEADERS.items():
        original = f"hepta.hia.program.{old}.v1"
        header = f"hepta.hia.program.{mode}.v1"
        assert original in words and header not in words and len(header) <= 32
        words[header] = max(words.values()) + 1
        init += (f"        if get(w, 8) == @{header}@:\n"
                 "            put(w, 752, 1)\n"
                 f"            put(w, 8, @{original}@)\n")
    once = parent.once
    marker = "        put(w, 736, 0)\n"
    text = once(text, marker, init + marker)
    # RSP requires a SIB, so only existing supported ModRM bases are eligible.
    marker = "    emit(o, w, 128 + reg * 8 + base)\n    emit4(o, w, disp)\n"
    text = once(text, marker, """    if get(w, 752) == 1 and base != 4 and (disp <= 127 or disp >= 18446744073709551488):
        emit(o, w, 64 + reg * 8 + base)
        emit(o, w, disp & 255)
        return 0
""" + marker)
    # Writing EAX zero-extends; C7 /0 sign-extends its immediate. Neither
    # instruction changes flags, including the all-zero special case.
    marker = "        emit(o, w, 72)\n        emit(o, w, 184)\n        emit8(o, w, x)\n"
    text = once(text, marker, """        if get(w, 752) == 1 and x <= 4294967295:
            emit(o, w, 184)
            emit4(o, w, x)
        else:
            if get(w, 752) == 1 and x >= 18446744071562067968:
                emit(o, w, 72)
                emit(o, w, 199)
                emit(o, w, 192)
                emit4(o, w, x)
            else:
                emit(o, w, 72)
                emit(o, w, 184)
                emit8(o, w, x)
""")
    return RUN.sub(group_emit, text), words, mapping


if __name__ == "__main__":
    with patch.object(edge, "source", source):
        edge.main()
