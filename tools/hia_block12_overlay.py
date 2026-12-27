#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author compact12 machine slots shared by non-overlapping HIA basic blocks."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_compact12_overlay as predecessor

PROFILE = "hepta.hia.program.block12.v1"
COMPILER_PROFILE = "hepta.hia.block12-compiler.v1"
INSTRUCTIONS = 11264
compact = predecessor.compact


def source(gen, byte_author, control=None):
    text, words, mapping, rows = predecessor.source(gen, byte_author, control)
    assert all(f"(w, {off}" not in text for off in (752, 760))
    # Logical variable IDs remain function-wide. variable() rejects reads
    # across blocks. Keep every loan, origin and ownership table keyed by
    # the original ID. Only the displacement in the native frame changes.
    once = compact.once
    text = once(text, "    function_start(o, w)\n",
                "    put(w, 752, 0)\n    function_start(o, w)\n")
    text = once(text, "    count = parse_params(s, w, 0)\n",
                "    put(w, 760, 0)\n    count = parse_params(s, w, 0)\n")
    marker = """    if get(w, 48) == 0:
        if v > get(w, fb + 40):
            put(w, fb + 40, v)
"""
    text = once(text, marker, """    if get(w, 744) == 1:
        count = get(w, 760)
        if count == 0:
            put(w, 752, v)
        if v != get(w, 752) + count:
            return fail(w, 38)
        put(w, 760, count + 1)
        v = count
""" + marker)
    old = "0 - 32 - v * 16 + word * 8"
    assert text.count(old) == 2
    text = text.replace(old, "0 - 32 - (v - get(w, 752)) * 16 + word * 8")
    # edge() stages every argument in scratch before writing any target.
    # Its destination slots are the first n slots of the successor block.
    # Adjust for the subtraction in store_var, without changing loan IDs.
    marker = "            v = get(w, bb + 32 + i * 16)\n"
    text = compact.segment(text, "edge", lambda body: once(body, marker, marker +
        "            if get(w, 744) == 1:\n                v = get(w, 752) + i\n"))
    return text, words, mapping, rows


if __name__ == "__main__":
    bridge = "--bridge" in sys.argv
    if bridge:
        sys.argv.remove("--bridge")
    # The established producer admits the smaller bridge. It changes
    # only compiler capacity and the two profile headers. The compiler
    # itself, including all successor rebuilds, uses full-sized frames.
    with patch.multiple(compact.parent, COMPILER_INSTRUCTIONS=INSTRUCTIONS), \
         patch.multiple(compact, source=predecessor.source if bridge else source,
                        PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE, MAX_VALUES=12,
                        SCRATCH_BYTES=208, RESULT_OFFSET=192, COMPILER_INSTRUCTIONS=INSTRUCTIONS, CONTROLS=()):
        compact.main()
