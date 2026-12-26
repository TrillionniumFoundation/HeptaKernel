#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a resource caller with exactly one permitted atomic I/O terminal."""
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootcall_overlay as boot

PROFILE = "hepta.hia.program.snapcall.v1"
COMPILER_PROFILE = "hepta.hia.snapcall-compiler.v1"
MAGIC, SECTION, CONTRACT = b"HIASNW01", ".hia.sabi", 12
TERMINAL = "native_disk_init_snapshot_views"
IMPORTS = {"native_disk_init_cr3_reload": (1, 1, 1), "native_disk_init_pic_mask_all": (), TERMINAL: (7, 7)}
EFFECTS = {"native_disk_init_cr3_reload": 24, "native_disk_init_pic_mask_all": 16, TERMINAL: 62}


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
        # Bit 32 names the atomic effect of the existing kernel-tlb reader.
        # The profile gains no hardware operations. Only the reader may import
        # that effect, and only together with the complete five-effect set.
        assert "atomic" not in words
        words["atomic"] = max(words.values()) + 1
        text = boot.base.once(text, """        if token == @privilege@:
            if get(w, 200) != 9:
                return fail(w, 65)
            flag = 16
""", """        if token == @privilege@ or token == @atomic@:
            if get(w, 200) != 9:
                return fail(w, 65)
            flag = 16
            if token == @atomic@:
                flag = 32
""")
        text = boot.base.once(text, "known_terminal == 0 and (effect & 16) != 0",
                              "known_terminal == 0 and (effect & 48) != 0")
        text = boot.base.once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 6)\n",
                              "    if get(w, 200) == 9:\n        emit8(o, w, 12)\n")
    return text, words, mapping, rows


def main():
    with configuration(), boot.configuration(), patch.object(boot.base, "source", source):
        boot.base.main()


if __name__ == "__main__":
    main()
