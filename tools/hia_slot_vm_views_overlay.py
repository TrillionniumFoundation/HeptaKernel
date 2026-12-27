#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Use block-local slots for HIA VM frame programs."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_slot_user_views_overlay as slots
import hia_viewedge_overlay as parent
import hia_vm_views_overlay as views

HEADERS = {"vmviews": "slotvm", "vmedge": "slotvmedge"}


def source(gen, byte_author):
    text, words, mapping = slots.source(gen, byte_author)
    # A staged self-call writes to the entry block starting at slot zero.
    once = slots.short.parent.once
    text = once(text, "                        store_var(o, w, i, 0)\n",
                "                        target = get(w, 760) + i\n"
                "                        store_var(o, w, target, 0)\n")
    text = once(text, "                            store_var(o, w, i, 1)\n",
                "                            store_var(o, w, target, 1)\n")
    text = once(text, "        if get(w, 752) == 1 and x <= 4294967295:",
                "        small = get(w, 752)\n        if small == 1 and x <= 4294967295:")
    text = once(text, "            if get(w, 752) == 1 and x >= 18446744071562067968:",
                "            if small == 1 and x >= 18446744071562067968:")
    # Keep staged and direct transfers on one definition of target slots.
    # Factoring the two paths keeps the original 10,240 operation ceiling.
    for name, indent in (("dest", 16), ("v", 12)):
        pad = " " * indent
        before = (pad + name + " = get(w, bb + 32 + i * 16)\n" +
                  pad + "if get(w, 752) == 1:\n" +
                  pad + "    " + name + " = get(w, 760) + i\n")
        text = slots.short.parent.once(text, before, pad + name + " = vm_target_slot(w, bb, i)\n")
    text += """
def vm_target_slot(w:mutbuf, bb:u64, i:u64) -> u64:
    if get(w, 752) == 1:
        return get(w, 760) + i
    return get(w, bb + 32 + i * 16)
"""
    return text, words, mapping


if __name__ == "__main__":
    with patch.multiple(parent, views=views, PROFILE="hepta.hia.program.vmedge.v1",
                        COMPILER_PROFILE="hepta.hia.vmedge-compiler.v1"), \
            patch.object(slots.short, "HEADERS", HEADERS), patch.object(parent.edges, "source", source):
        parent.main()
