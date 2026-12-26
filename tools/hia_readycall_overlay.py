#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restrict privileged startup imports to anonymous stack initialization and launch."""
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootcall_overlay as boot

PROFILE = "hepta.hia.program.readycall.v1"
COMPILER_PROFILE = "hepta.hia.readycall-compiler.v1"
MAGIC, SECTION, CONTRACT = b"HIARDW01", ".hia.rabi", 15
ANON = "native_disk_init_anon_stack"
LAUNCH = "native_disk_init_timer_handoff"
IMPORTS = {ANON: (7, 7, 7), LAUNCH: (7, 7, 1, 1)}
EFFECTS = {ANON: 30, LAUNCH: 30}


@contextmanager
def configuration():
    with patch.multiple(boot, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=MAGIC, SECTION=SECTION, CONTRACT=CONTRACT,
                        PRIVILEGED_IMPORTS=IMPORTS, PRIVILEGED_RESULTS={name: 1 for name in IMPORTS},
                        PRIVILEGED_EFFECTS=EFFECTS):
        yield


def source(gen, byte_author, *, bridge=False):
    with configuration():
        text, words, mapping, rows = boot.source(gen, byte_author, bridge=bridge)
    if not bridge:
        text = boot.base.once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 6)\n",
                              "    if get(w, 200) == 9:\n        emit8(o, w, 15)\n")
    return text, words, mapping, rows


def main():
    with configuration(), boot.configuration(), patch.object(boot.base, "source", source):
        boot.base.main()


if __name__ == "__main__":
    main()
