#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a seven-view boot coordinator with an exact pair of privileged providers."""
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootcall_overlay as boot
from hia_imagecall_overlay import compact_private

PROFILE = "hepta.hia.program.pipeline.v1"
COMPILER_PROFILE = "hepta.hia.pipeline-compiler.v1"
MAGIC, SECTION, CONTRACT = b"HIAPIW01", ".hia.zabi", 20
EARLY = "native_disk_init_early_start"
IMAGE = "native_disk_init_image_prepare"
IMPORTS = {EARLY: (6, 6, 7, 7, 7), IMAGE: (6, 7, 7, 7)}
EFFECTS = {EARLY: 62, IMAGE: 30}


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
        # Only the exact snapshot-capable early boot provider imports atomic.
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
                              "known_terminal == 0 and ((effect & 48) != 0 or arity >= 4)")
        once = boot.base.once
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 6)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 20)\n")
        # Eight stack lanes belong to the one public entry. The two imports
        # each receive the tail of their own exact view tuple on the stack.
        check = "            view_signature(w, fb + 48, get(w, fb + 24))"
        text = once(text, check, """            if get(w, 200) == 9:
                if get(w, fb + 24) != 7 or get(w, fb + 48) != 6 or get(w, fb + 56) != 6 or get(w, fb + 64) != 7 or get(w, fb + 72) != 7 or get(w, fb + 80) != 7 or get(w, fb + 88) != 7 or get(w, fb + 96) != 7:
                    return fail(w, 83)
            else:
                view_signature(w, fb + 48, get(w, fb + 24))""")
        last = "    if lane == 5:\n        emit_bytes(o, w, 13142348, 3)\n"
        loads = "".join(f"    if get(w, 200) == 9 and lane == {n}:\n"
                        f"        mem(o, w, 139, 0, 5, {16 + 8 * (n - 6)})\n" for n in range(6, 14))
        text = once(text, last, last + loads)
        # Reserve seven 16-byte inputs and a single result for all private edges.
        text = compact_private(text)
        for expression in ("count >= ", "n >= ", "count > "):
            needle = "get(w, 200) == 9 and " + expression
            text = once(text, needle + "4)", needle + "7)")
        text = once(text, " + 2) * 16 + 80\n", " + 2) * 16 + 128\n")
        text = once(text, "        return 64\n    return 512\n", "        return 112\n    return 512\n")
        signature = "def view_signature(w:mutbuf, params:u64, count:u64) -> u64:\n"
        text = once(text, signature, signature + """    if get(w, 200) == 9 and count >= 4:
        if count == 4 and get(w, params) == 6 and get(w, params + 8) == 7 and get(w, params + 16) == 7 and get(w, params + 24) == 7:
            return 0
        if count == 5 and get(w, params) == 6 and get(w, params + 8) == 6 and get(w, params + 16) == 7 and get(w, params + 24) == 7 and get(w, params + 32) == 7:
            return 0
        return fail(w, 83)
""")
        start = text.index("def view_link_call(")
        end = text.index("def view_export_wrapper(", start)
        body = text[start:end]
        marker = "    view_signature(w, record + 64, count)\n"
        body = once(body, marker, marker + """    if get(w, 200) == 9 and count == 5:
        load_var(o, w, 0, get(w, ARGS + 32), 1)
        emit(o, w, 80)
        load_var(o, w, 0, get(w, ARGS + 32), 0)
        emit(o, w, 80)
    if get(w, 200) == 9 and count >= 4:
        load_var(o, w, 0, get(w, ARGS + 24), 1)
        emit(o, w, 80)
        load_var(o, w, 0, get(w, ARGS + 24), 0)
        emit(o, w, 80)
""")
        marker = "        relocation(o, w, 5, index)\n"
        body = once(body, marker, marker + """        if get(w, 200) == 9 and count >= 4:
            emit_bytes(o, w, 12878664, 3)
            emit(o, w, (count - 3) * 16)
""")
        text = text[:start] + body + text[end:]
    return text, words, mapping, rows


def main():
    with configuration(), boot.configuration(), patch.object(boot.base, "source", source):
        boot.base.main()


if __name__ == "__main__":
    main()
