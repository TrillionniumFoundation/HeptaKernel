#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Lower the explicit paired boot continuation to a typed no-return transfer."""
from pathlib import Path
import re
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootpair_overlay as pair

PROFILE = "hepta.hia.program.boottail.v1"
COMPILER_PROFILE = "hepta.hia.boottail-compiler.v1"
STOP = "native_disk_init_stop_start"


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = pair.source(gen, byte_author, bridge=bridge)
    if not bridge:
        once = pair.vector.flow.pipeline.boot.base.once
        text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 28)\n",
                    "    if get(w, 200) == 9:\n        emit8(o, w, 31)\n")
        assert "tailto" not in words
        words["tailto"] = max(words.values()) + 1
        # Slot 3 is the no-result stop entry. It receives two views and
        # two live scalars. All ordinary imports keep their call profiles.
        shape = "                if arity != 4 or results != 1 or typ != 1 or effect != 30:"
        start = text.index("def link_read_imports(")
        end = text.index("\ndef ", start + 4)
        before, part, after = text[:start], text[start:end], text[end:]
        imports, = re.findall(r"record = ([0-9]+) \+ count \* 160", part)
        at = part.rindex(shape)
        part = part[:at] + once(part[at:], shape,
                "                if count != 3 or arity != 4 or results != 0 or typ != 0 or effect != 30:")
        marker = "        account_nodes(w, 8 + arity)\n"
        part = once(part, marker, marker + """    if get(w, 200) == 9:
        if count != 4 or get(w, IMPORT_BASE + 520) != 0 or get(w, IMPORT_BASE + 528) != 30:
            return fail(w, 85)
        expect(s, w, @tailto@)
        separated(w)
        identifier(s, w)
        if lookup_identifier(s, w, IMPORT_BASE, 160, count) != 3:
            return fail(w, 85)
        next_token(s, w)
        expect(s, w, 10)
        account_nodes(w, 2)
""")
        text = before + part + after
        marker = "    if get(w, 200) == 9 and count >= 4:\n        if count == 4 and get(w, params) == 6"
        text = once(text, marker, """    if get(w, 200) == 9 and count >= 4:
        if count == 4 and get(w, params) == 7 and get(w, params + 8) == 7 and get(w, params + 16) == 1 and get(w, params + 24) == 1:
            return 0
        if count == 4 and get(w, params) == 6""")
        start = text.index("def view_link_call(")
        head, body = text[:start], text[start:]
        marker = "    view_signature(w, record + 64, count)\n"
        text = head + once(body, marker, """    if get(w, 200) == 9 and index == 3:
        return fail(w, 85)
""" + marker)
        # Enter by aligned JMP. The private call still uses a real return
        # word. Save the stop vector immediately after the 16 boot and 5
        # callback words. It is independent of the provider-clobbered GPRs.
        # This compiler has a single view export ABI. Specialize its
        # wrapper and explicitly refuse unrelated public view profiles.
        start = text.index("def view_from_register(")
        end = text.index("def view_link_call(", start)
        text = text[:start] + """def view_from_register(o:mutbuf, w:mutbuf, lane:u64) -> u64:
    if lane >= 16:
        return fail(w, 83)
    mem(o, w, 139, 0, 7, lane * 8)
    return 0

""" + text[end:]
        start = text.index("def view_export_wrapper(")
        prefix = text[:start]
        body = text[start:]
        end = body.index("    put(w, record + 40, get(w, 56) - get(w, record + 32))")
        begin = body.index("    count = get(w, fb + 24)")
        body = body[:begin] + """    if get(w, 200) != 9 or get(w, fb + 176) != 62:
        return fail(w, 85)
    put(w, record + 32, get(w, 56))
    emit_bytes(o, w, 3850979413, 4)
    emit_bytes(o, w, 15499592, 3)
    emit4(o, w, 200)
    mem(o, w, 141, 0, 7, 168)
    mem(o, w, 137, 0, 5, 0 - 8)
    lane = 0
    while lane < 16:
        view_from_register(o, w, lane)
        mem(o, w, 137, 0, 5, 0 - 200 + lane * 8)
        lane = lane + 1
    mem(o, w, 141, 7, 5, 0 - 200)
    mem(o, w, 141, 6, 5, 0 - 64)
    emit(o, w, 232)
    relocation(o, w, 1, f)
    mem(o, w, 139, 0, 5, 0 - 64)
    mem(o, w, 139, 2, 5, 0 - 48)
    emit(o, w, 250)
    mem(o, w, 139, 7, 5, 0 - 8)
    emit(o, w, 201)
    put(w, IMPORT_BASE + 536, get(w, IMPORT_BASE + 536) + 1)
    if get(w, 48) > 0:
        put(w, 680, get(w, 680) + 1)
        emit(o, w, 233)
        relocation(o, w, 5, 3)
""" + body[end:]
        text = (prefix + body).replace("IMPORT_BASE", imports)
    return text, words, mapping, rows


if __name__ == "__main__":
    flow = pair.vector.flow
    with patch.multiple(flow.pipeline, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIABTW01", SECTION=".hia.6abi", CONTRACT=31,
                        IMPORTS={**flow.IMPORTS, STOP: (7, 7, 1, 1)},
                        EFFECTS={**flow.EFFECTS, STOP: 30}, source=source):
        flow.pipeline.main()
