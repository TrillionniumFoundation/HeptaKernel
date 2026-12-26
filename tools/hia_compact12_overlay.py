#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild a separate 12-value compact profile for larger private control-flow edges."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_compact_overlay as compact

PROFILE = "hepta.hia.program.compact12.v1"
COMPILER_PROFILE = "hepta.hia.compact12-compiler.v1"
VALUES = 12
OFFSET = VALUES * 16
SCRATCH = OFFSET + 16
original = compact.source


def source(gen, byte_author, control=None):
    if control is not None:
        raise ValueError("unsupported compact12 variant")
    text, words, mapping, rows = original(gen, byte_author)
    # Enlarge only private parameters, block edges and their shared scratch.
    # Public calls retain the predecessor four-value and six-lane limits.
    for name in ("count", "n"):
        key = f"get(w, 744) == 1 and {name} >= "
        text = compact.once(text, key + "4", key + str(VALUES))
    text = compact.once(text, "        scratch = 80\n", f"        scratch = {SCRATCH}\n")
    text = compact.once(text, "        return 64\n    return 512\n",
                        f"        return {OFFSET}\n    return 512\n")
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(compact, source=source, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAX_VALUES=VALUES, SCRATCH_BYTES=SCRATCH, RESULT_OFFSET=OFFSET, CONTROLS=()):
        compact.main()
