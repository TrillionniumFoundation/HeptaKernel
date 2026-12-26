#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restrict privileged startup imports to syscall setup and timer activation."""
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootcall_overlay as boot

PROFILE = "hepta.hia.program.launchcall.v1"
COMPILER_PROFILE = "hepta.hia.launchcall-compiler.v1"
MAGIC, SECTION, CONTRACT = b"HIALAW01", ".hia.xabi", 13
SYSCALL = "native_disk_init_syscall_start"
TIMER = "native_disk_init_timer_start"
IMPORTS = {SYSCALL: (1, 1, 1, 1, 1), TIMER: (1, 1, 1)}
EFFECTS = {SYSCALL: 26, TIMER: 30}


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
                              "    if get(w, 200) == 9:\n        emit8(o, w, 13)\n")
    return text, words, mapping, rows


def main():
    with configuration(), boot.configuration(), patch.object(boot.base, "source", source):
        boot.base.main()


if __name__ == "__main__":
    main()
