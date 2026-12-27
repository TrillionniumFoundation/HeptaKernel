#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Use block-local slots for exact-import UserViews programs."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_short_views_overlay as short
import hia_viewedge_overlay as parent

HEADERS = {"userviews": "slotuser", "viewedge": "slotuedge"}


def source(gen, byte_author):
    text, words, mapping = short.source(gen, byte_author)
    once = short.parent.once
    assert not any(f"(w, {offset}" in text for offset in (760, 768))
    # Only these two explicit headers set the short flag (752). Keep
    # all ownership, origin and type records indexed by logical IDs.
    text = once(text, "    function_start(o, w)\n",
                "    put(w, 760, 0)\n    function_start(o, w)\n")
    text = once(text, "    count = parse_params(s, w, 0)\n",
                "    put(w, 768, 0)\n    count = parse_params(s, w, 0)\n")
    marker = """    if get(w, 48) == 0:
        if v > get(w, fb + 40):
            put(w, fb + 40, v)
"""
    text = once(text, marker, """    if get(w, 752) == 1:
        count = get(w, 768)
        if count == 0:
            put(w, 760, v)
        if v != get(w, 760) + count:
            return fail(w, 38)
        put(w, 768, count + 1)
        v = count
""" + marker)
    old = "0 - 32 - v * 16 + word * 8"
    assert text.count(old) == 2
    text = text.replace(old, "0 - 32 - (v - get(w, 760)) * 16 + word * 8")
    # For a direct transfer in ascending order, only earlier target slots
    # can have been overwritten. If any such word might be needed, stage
    # the entire edge through the existing parallel-copy scratch.
    marker = "        src = get(w, ARGS + i * 8)\n"
    text = once(text, marker, marker + """        if get(w, 752) == 1:
            if src - get(w, 760) < i:
                return 0
""")
    marker = "        while j < n:\n            if src == get(w, bb + 32 + j * 16):\n"
    text = once(text, marker, marker.replace("while j < n:", "while j < n and get(w, 752) == 0:"))
    # store_var subtracts the current block base. Successor parameters
    # always begin at slot zero, in both direct and staged transfers.
    for ident, spaces in (("dest", 16), ("v", 12)):
        pad = " " * spaces
        marker = pad + ident + " = get(w, bb + 32 + i * 16)\n"
        text = once(text, marker, marker + pad + "if get(w, 752) == 1:\n"
                    + pad + "    " + ident + " = get(w, 760) + i\n")
    return text, words, mapping


if __name__ == "__main__":
    with patch.object(short, "HEADERS", HEADERS), patch.object(parent.edges, "source", source):
        parent.main()
