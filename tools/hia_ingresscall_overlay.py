#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Use an exact callback export with two scalar stack words and three mutable views."""
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootcall_overlay as boot
from hia_imagecall_overlay import compact_private

PROFILE = "hepta.hia.program.ingresscall.v1"
COMPILER_PROFILE = "hepta.hia.ingress-compiler.v1"
MAGIC, SECTION, CONTRACT = b"HIAIGW01", ".hia.iabi", 23
TERMINAL = "native_disk_init_usercopy_frame"
IMPORTS = {TERMINAL: (7, 7, 7)}
EFFECTS = {TERMINAL: 30}


@contextmanager
def configuration():
    with patch.multiple(boot, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=MAGIC, SECTION=SECTION, CONTRACT=CONTRACT,
                        PRIVILEGED_IMPORTS=IMPORTS, PRIVILEGED_RESULTS={TERMINAL: 3},
                        PRIVILEGED_EFFECTS=EFFECTS):
        yield


def source(gen, byte_author, *, bridge=False):
    with configuration():
        text, words, mapping, rows = boot.source(gen, byte_author, bridge=bridge)
    if not bridge:
        text = boot.base.once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 6)\n",
                              "    if get(w, 200) == 9:\n        emit8(o, w, 23)\n")
        # The caller pushes RSP first and then RDI. Imports stay register only.
        once = boot.base.once
        check = "            view_signature(w, fb + 48, get(w, fb + 24))"
        text = once(text, check, """            if get(w, 200) == 9:
                if get(w, fb + 24) != 5 or get(w, fb + 48) != 7 or get(w, fb + 56) != 7 or get(w, fb + 64) != 7 or get(w, fb + 72) != 1 or get(w, fb + 80) != 1:
                    return fail(w, 83)
            else:
                view_signature(w, fb + 48, get(w, fb + 24))""")
        last = "    if lane == 5:\n        emit_bytes(o, w, 13142348, 3)\n"
        loads = "".join(f"    if get(w, 200) == 9 and lane == {n}:\n"
                        f"        mem(o, w, 139, 0, 5, {16 + 8 * (n - 6)})\n" for n in range(6, 8))
        text = once(text, last, last + loads)
        # Reserve five 16-byte inputs and a single result for all private edges.
        text = compact_private(text)
        for expression in ("count >= ", "n >= ", "count > "):
            needle = "get(w, 200) == 9 and " + expression
            text = once(text, needle + "4)", needle + "5)")
        text = once(text, " + 2) * 16 + 80\n", " + 2) * 16 + 96\n")
        text = once(text, "        return 64\n    return 512\n", "        return 80\n    return 512\n")
    return text, words, mapping, rows


def main():
    with configuration(), boot.configuration(), patch.object(boot.base, "source", source):
        boot.base.main()


if __name__ == "__main__":
    main()
