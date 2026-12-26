#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Return an HIA callback's checked frame or diagnostic in RAX and its action in RDX."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_framevector_overlay as vector
from hia_paired_export import paired_export

PROFILE = "hepta.hia.program.framepair.v1"
COMPILER_PROFILE = "hepta.hia.framepair-compiler.v1"


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = vector.source(gen, byte_author, bridge=bridge)
    if not bridge:
        once = vector.ingress.boot.base.once
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 25)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 27)\n")
        text = paired_export(text, once)
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(vector.ingress, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIAFPW01", SECTION=".hia.2abi", CONTRACT=27, source=source):
        vector.ingress.main()
