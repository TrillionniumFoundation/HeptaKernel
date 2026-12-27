#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit a 14-value block-local compiler for the parser and page ownership checker."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_block12_overlay as shared
import hia_compact14_overlay as layout

PROFILE = "hepta.hia.program.block14.v1"
COMPILER_PROFILE = "hepta.hia.block14-compiler.v1"


if __name__ == "__main__":
    bridge = "--bridge" in sys.argv
    if bridge:
        sys.argv.remove("--bridge")
    with patch.multiple(shared.predecessor, VALUES=layout.VALUES, SCRATCH=layout.SCRATCH, OFFSET=layout.OFFSET), \
         patch.multiple(shared.compact.parent, COMPILER_INSTRUCTIONS=shared.INSTRUCTIONS), \
         patch.multiple(shared.compact, source=shared.predecessor.source if bridge else shared.source,
                        PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE, MAX_VALUES=layout.VALUES,
                        SCRATCH_BYTES=layout.SCRATCH, RESULT_OFFSET=layout.OFFSET,
                        COMPILER_INSTRUCTIONS=shared.INSTRUCTIONS, CONTROLS=()):
        shared.compact.main()
