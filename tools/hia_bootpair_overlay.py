#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Lower a two-word boot result and reuse disjoint block storage in the entry."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootvector_overlay as vector
from hia_paired_export import paired_export, entry_slots

PROFILE = "hepta.hia.program.bootpair.v1"
COMPILER_PROFILE = "hepta.hia.bootpair-compiler.v1"


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = vector.source(gen, byte_author, bridge=bridge)
    if not bridge:
        once = vector.flow.pipeline.boot.base.once
        text = paired_export(text, once)
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 24)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 28)\n")
        text = entry_slots(text, once, 16)
    return text, words, mapping, rows


if __name__ == "__main__":
    flow = vector.flow
    with patch.multiple(flow.pipeline, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIABPW01", SECTION=".hia.3abi", CONTRACT=28,
                        IMPORTS=flow.IMPORTS, EFFECTS=flow.EFFECTS, source=source):
        flow.pipeline.main()
