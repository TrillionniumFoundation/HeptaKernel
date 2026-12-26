#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restrict privileged startup imports to prepared launch and the fixed user-mode handoff."""
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootcall_overlay as boot

PROFILE = "hepta.hia.program.entrycall.v1"
COMPILER_PROFILE = "hepta.hia.entrycall-compiler.v1"
MAGIC, SECTION, CONTRACT = b"HIAENW01", ".hia.eabi", 17
READY = "native_disk_init_prepare_user"
ENTER = "native_enter_user"
IMPORTS = {READY: (7, 7, 7), ENTER: (1,)}
EFFECTS = {READY: 30, ENTER: 26}


@contextmanager
def configuration():
    with patch.multiple(boot, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=MAGIC, SECTION=SECTION, CONTRACT=CONTRACT,
                        PRIVILEGED_IMPORTS=IMPORTS, PRIVILEGED_RESULTS={READY: 1, ENTER: 3},
                        PRIVILEGED_EFFECTS=EFFECTS):
        yield


def source(gen, byte_author, *, bridge=False):
    with configuration():
        text, words, mapping, rows = boot.source(gen, byte_author, bridge=bridge)
    if not bridge:
        text = boot.base.once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 6)\n",
                              "    if get(w, 200) == 9:\n        emit8(o, w, 17)\n")
    return text, words, mapping, rows


def main():
    with configuration(), boot.configuration(), patch.object(boot.base, "source", source):
        boot.base.main()


if __name__ == "__main__":
    main()
