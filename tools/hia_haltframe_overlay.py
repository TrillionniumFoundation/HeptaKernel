#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add an explicit privileged halt terminator to the paired callback profile."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_framepair_overlay as pair
from hia_paired_export import entry_slots

PROFILE = "hepta.hia.program.haltframe.v1"
COMPILER_PROFILE = "hepta.hia.haltframe-compiler.v1"


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = pair.source(gen, byte_author, bridge=bridge)
    if not bridge:
        once = pair.vector.ingress.boot.base.once
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 27)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 29)\n")
        text = entry_slots(text, once, 32)
        assert "halt" not in words
        words["halt"] = max(words.values()) + 1
        # The new terminal has no successor. Only the paired exported
        # function may use it. Existing trap codes continue to emit UD2.
        marker = "    if code < @allocation@ or code > @user@:"
        text = once(text, marker, """    if code == @halt@:
        if get(w, 200) != 9 or get(w, 72) != 0:
            return fail(w, 67)
        require_effects(w, 24)
        next_token(s, w)
        account_nodes(w, 3)
        # CLI, then HLT. After a wakeup, jump back to HLT.
        emit(o, w, 250)
        emit(o, w, 244)
        emit(o, w, 235)
        emit(o, w, 253)
        return 0
""" + marker)
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(pair.vector.ingress, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIAHFW01", SECTION=".hia.4abi", CONTRACT=29, source=source):
        pair.vector.ingress.main()
