#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an eight-view entry from boot resources through first user dispatch."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_pipeline_overlay as pipeline

base_source = pipeline.source

PROFILE = "hepta.hia.program.bootflow.v1"
COMPILER_PROFILE = "hepta.hia.bootflow-compiler.v1"
ENTRY = "native_disk_init_user_entry"
IMPORTS = {**pipeline.IMPORTS, ENTRY: (7, 7, 7)}
EFFECTS = {**pipeline.EFFECTS, ENTRY: 30}


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = base_source(gen, byte_author, bridge=bridge)
    if not bridge:
        once = pipeline.boot.base.once
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 20)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 21)\n")
        text = once(text, "get(w, fb + 24) != 7 or get(w, fb + 48)",
                    "get(w, fb + 24) != 8 or get(w, fb + 48)")
        text = once(text, "get(w, fb + 96) != 7:", "get(w, fb + 96) != 7 or get(w, fb + 104) != 7:")
        last = "    if get(w, 200) == 9 and lane == 13:\n        mem(o, w, 139, 0, 5, 72)\n"
        text = once(text, last, last + """    if get(w, 200) == 9 and lane == 14:
        mem(o, w, 139, 0, 5, 80)
    if get(w, 200) == 9 and lane == 15:
        mem(o, w, 139, 0, 5, 88)
""")
        for expression in ("count >= ", "n >= ", "count > "):
            needle = "get(w, 200) == 9 and " + expression
            text = once(text, needle + "7)", needle + "8)")
        text = once(text, " + 2) * 16 + 128\n", " + 2) * 16 + 144\n")
        text = once(text, "        return 112\n    return 512\n", "        return 128\n    return 512\n")
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(pipeline, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIABFW01", SECTION=".hia.wabi", CONTRACT=21,
                        IMPORTS=IMPORTS, EFFECTS=EFFECTS, source=source):
        pipeline.main()
