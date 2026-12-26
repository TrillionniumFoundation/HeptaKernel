#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the image preparation profile with one SysV stack-passed mutable view."""
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootcall_overlay as boot

PROFILE = "hepta.hia.program.imagecall.v1"
COMPILER_PROFILE = "hepta.hia.imagecall-compiler.v1"
MAGIC, SECTION, CONTRACT = b"HIAIMW01", ".hia.jabi", 18
PAGES = "native_disk_init_pages_loader"
IMPORTS = {PAGES: (7, 7, 7)}
EFFECTS = {PAGES: 30}


@contextmanager
def configuration():
    with patch.multiple(boot, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=MAGIC, SECTION=SECTION, CONTRACT=CONTRACT,
                        PRIVILEGED_IMPORTS=IMPORTS, PRIVILEGED_RESULTS={PAGES: 1},
                        PRIVILEGED_EFFECTS=EFFECTS):
        yield


def source(gen, byte_author, *, bridge=False):
    with configuration():
        text, words, mapping, rows = boot.source(gen, byte_author, bridge=bridge)
    if not bridge:
        text = boot.base.once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 6)\n",
                              "    if get(w, 200) == 9:\n        emit8(o, w, 18)\n")
        # Only this export may cross the six-lane limit. Imports always use
        # view_signature and the existing register-only call emitter.
        check = "            view_signature(w, fb + 48, get(w, fb + 24))"
        text = boot.base.once(text, check, """            if get(w, 200) == 9:
                if get(w, fb + 24) != 4 or get(w, fb + 48) != 6 or get(w, fb + 56) != 7 or get(w, fb + 64) != 7 or get(w, fb + 72) != 7:
                    return fail(w, 83)
            else:
                view_signature(w, fb + 48, get(w, fb + 24))""")
        last = "    if lane == 5:\n        emit_bytes(o, w, 13142348, 3)\n"
        text = boot.base.once(text, last, last + """    if get(w, 200) == 9 and lane == 6:
        mem(o, w, 139, 0, 5, 16)
    if get(w, 200) == 9 and lane == 7:
        mem(o, w, 139, 0, 5, 24)
""")
        # Private calls and block transfers share four 16-byte input slots
        # and one result slot. No other payload or compiler header selects it.
        text = compact_private(text)
    return text, words, mapping, rows


def compact_private(text):
    def edit(text, name, old, new):
        first = text.index("def " + name + "(")
        end = text.index("\ndef ", first + 1)
        return text[:first] + boot.base.once(text[first:end], old, new) + text[end:]

    for name, var, limit, maximum in (
        ("parse_params", "count", 16, 4), ("args", "n", 16, 4),
        ("view_signature", "count", 6, 4), ("read_result_types", "count", 3, 1),
        ("owned_read_outputs", "count", 3, 1),
    ):
        comparator = ">" if name == "view_signature" else ">="
        old = f"if {var} {comparator} {limit}:"
        text = edit(text, name, old, old[:-1] + f" or (get(w, 200) == 9 and {var} {comparator} {maximum}):")
    scalar = "        if scalar_type(t) != 1 and resource_type(t) != 1:\n"
    text = edit(text, "read_result_types", scalar,
                "        if get(w, 200) == 9 and scalar_type(t) != 1:\n            return fail(w, 3)\n" + scalar)
    expression = "(get(w, FBASE + get(w, 72) * FSTRIDE + 40) + 2) * 16"
    text = edit(text, "frame", f"    return {expression} + 576",
                f"    if get(w, 200) == 9:\n        return {expression} + 80\n    return {expression} + 576")
    assert text.count("0 - frame(w) + 512") == 3
    text = text.replace("0 - frame(w) + 512", "0 - frame(w) + image_result_offset(w)")
    return text + """
def image_result_offset(w:mutbuf) -> u64:
    if get(w, 200) == 9:
        return 64
    return 512
"""


def main():
    with configuration(), boot.configuration(), patch.object(boot.base, "source", source):
        boot.base.main()


if __name__ == "__main__":
    main()
