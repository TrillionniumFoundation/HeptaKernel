#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a five-view early boot coordinator with an exact pair of privileged providers."""
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootcall_overlay as boot
from hia_imagecall_overlay import compact_private

PROFILE = "hepta.hia.program.earlycall.v1"
COMPILER_PROFILE = "hepta.hia.earlycall-compiler.v1"
MAGIC, SECTION, CONTRACT = b"HIAERW01", ".hia.yabi", 19
DESCRIPTOR = "native_disk_init_descriptor_admit"
BOOT = "native_disk_init_boot_resources"
IMPORTS = {DESCRIPTOR: (6, 6, 7), BOOT: (7, 7, 7)}
EFFECTS = {DESCRIPTOR: 30, BOOT: 62}


@contextmanager
def configuration():
    # The underlying authoring helper packs at most 32 bytes per comparison.
    # Complete the longer name with a second comparison in the final source.
    imports = {name[:32]: params for name, params in IMPORTS.items()}
    with patch.multiple(boot, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=MAGIC, SECTION=SECTION, CONTRACT=CONTRACT,
                        PRIVILEGED_IMPORTS=imports, PRIVILEGED_RESULTS={name: 1 for name in imports},
                        PRIVILEGED_EFFECTS={name[:32]: value for name, value in EFFECTS.items()}):
        yield


def source(gen, byte_author, *, bridge=False):
    with configuration():
        text, words, mapping, rows = boot.source(gen, byte_author, bridge=bridge)
    if not bridge:
        # Only the exact snapshot-capable resource provider imports atomic.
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
        once = boot.base.once
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 6)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 19)\n")
        raw = DESCRIPTOR.encode()
        assert len(raw) == 33
        prefix = ", ".join(str(int.from_bytes(raw[i:i + 8], "little")) for i in range(0, 32, 8))
        old = f"if match(s, get(w, record), get(w, record + 8), 32, {prefix}) == 1:"
        new = (f"if get(w, record + 8) == 33 and match(s, get(w, record), 32, 32, {prefix}) == 1 and "
               f"match(s, get(w, record) + 32, 1, 1, {raw[32]}, 0, 0, 0) == 1:")
        text = once(text, old, new)
        # Only the exported five-view tuple may use four incoming stack words.
        check = "            view_signature(w, fb + 48, get(w, fb + 24))"
        text = once(text, check, """            if get(w, 200) == 9:
                if get(w, fb + 24) != 5 or get(w, fb + 48) != 6 or get(w, fb + 56) != 6 or get(w, fb + 64) != 7 or get(w, fb + 72) != 7 or get(w, fb + 80) != 7:
                    return fail(w, 83)
            else:
                view_signature(w, fb + 48, get(w, fb + 24))""")
        last = "    if lane == 5:\n        emit_bytes(o, w, 13142348, 3)\n"
        loads = "".join(f"    if get(w, 200) == 9 and lane == {n}:\n"
                        f"        mem(o, w, 139, 0, 5, {16 + 8 * (n - 6)})\n" for n in range(6, 10))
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
