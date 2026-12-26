#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a two-view privileged loader call, isolated from all earlier profiles."""
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootcall_overlay as boot

PROFILE = "hepta.hia.program.loadcall.v1"
COMPILER_PROFILE = "hepta.hia.loadcall-compiler.v1"
MAGIC, SECTION, CONTRACT = b"HIALDW01", ".hia.labi", 11
TERMINAL = "native_disk_init_loader_views"


@contextmanager
def configuration():
    with patch.multiple(boot, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=MAGIC, SECTION=SECTION, CONTRACT=CONTRACT,
                        PRIVILEGED_IMPORTS={TERMINAL: (7, 7)},
                        PRIVILEGED_RESULTS={TERMINAL: 1}, PRIVILEGED_EFFECTS={TERMINAL: 30}):
        yield


def source(gen, byte_author, *, bridge=False):
    with configuration():
        text, words, mapping, rows = boot.source(gen, byte_author, bridge=bridge)
    if not bridge:
        # Boot-call emits its metadata discriminator literally in the final stage.
        text = boot.base.once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 6)\n",
                              "    if get(w, 200) == 9:\n        emit8(o, w, 11)\n")
    return text, words, mapping, rows


def main():
    with configuration(), boot.configuration(), patch.object(boot.base, "source", source):
        boot.base.main()


if __name__ == "__main__":
    main()
