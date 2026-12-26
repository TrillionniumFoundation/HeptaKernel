#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add a bounded 14-value private layout for the HIA ownership verifier."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_compact12_overlay as wide

PROFILE = "hepta.hia.program.compact14.v1"
COMPILER_PROFILE = "hepta.hia.compact14-compiler.v1"
VALUES = 14
OFFSET = VALUES * 16
SCRATCH = OFFSET + 16


if __name__ == "__main__":
    with patch.multiple(wide, VALUES=VALUES, SCRATCH=SCRATCH, OFFSET=OFFSET), \
         patch.multiple(wide.compact, source=wide.source, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAX_VALUES=VALUES, SCRATCH_BYTES=SCRATCH, RESULT_OFFSET=OFFSET, CONTROLS=()):
        wide.compact.main()
