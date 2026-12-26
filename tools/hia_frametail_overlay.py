#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Return to the captured caller or transfer a refused frame to the stop import."""
from pathlib import Path
import re
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_haltframe_overlay as halt

PROFILE = "hepta.hia.program.frametail.v1"
COMPILER_PROFILE = "hepta.hia.frametail-compiler.v1"
STOP = "native_disk_init_stop_start"


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = halt.source(gen, byte_author, bridge=bridge)
    if bridge:
        return text, words, mapping, rows
    once = halt.pair.vector.ingress.boot.base.once
    text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 29)\n",
                "    if get(w, 200) == 9:\n        emit8(o, w, 32)\n")
    assert "failto" not in words
    words["failto"] = max(words.values()) + 1
    # A refusal consumes RAX as the diagnostic and supplies a zero source
    # tag. Only this typed continuation may reference the stop import.
    start = text.index("def link_read_imports(")
    end = text.index("\ndef ", start + 4)
    first, part, last = text[:start], text[start:end], text[end:]
    imports, = re.findall(r"record = ([0-9]+) \+ count \* 160", part)
    raw = STOP.encode()
    packed = ", ".join(str(int.from_bytes(raw[i:i + 8], "little")) for i in range(0, 32, 8))
    marker = "            if known_terminal == 0 and (effect & 16) != 0:\n"
    part = once(part, marker, f"""            if match(s, get(w, record), get(w, record + 8), {len(raw)}, {packed}) == 1:
                known_terminal = 1
                if count != 3 or arity != 4 or results != 0 or typ != 0 or effect != 30:
                    return fail(w, 85)
                if get(w, record + 64) != 7 or get(w, record + 72) != 7 or get(w, record + 80) != 1 or get(w, record + 88) != 1:
                    return fail(w, 85)
""" + marker)
    marker = "        account_nodes(w, 8 + arity)\n"
    part = once(part, marker, marker + """    if get(w, 200) == 9:
        if count != 4 or get(w, IMPORT_BASE + 520) != 0 or get(w, IMPORT_BASE + 528) != 30:
            return fail(w, 85)
        expect(s, w, @failto@)
        separated(w)
        identifier(s, w)
        if lookup_identifier(s, w, IMPORT_BASE, 160, count) != 3:
            return fail(w, 85)
        next_token(s, w)
        expect(s, w, 10)
        account_nodes(w, 2)
""")
    text = first + part + last
    begin = text.index("def view_from_register(")
    end = text.index("def view_link_call(", begin)
    # The callback inherits the existing return word. RBP after PUSH
    # records its actual aligned stack observation. RDI supplies the live
    # view pointer and its scalar capture. RSI points to the fixed words.
    text = text[:begin] + """def view_from_register(o:mutbuf, w:mutbuf, lane:u64) -> u64:
    if lane == 0 or lane == 6:
        emit_bytes(o, w, 16288072, 3)
        return 0
    if lane < 6:
        mem(o, w, 139, 0, 6, (lane - 1) * 8)
        return 0
    if lane == 7:
        emit_bytes(o, w, 15239496, 3)
        return 0
    return fail(w, 83)

""" + text[end:]
    start = text.index("def view_link_call(")
    marker = "    view_signature(w, record + 64, count)\n"
    text = text[:start] + once(text[start:], marker, """    if get(w, 200) == 9 and index == 3:
        return fail(w, 85)
""" + marker)
    start = text.index("def view_export_wrapper(")
    head, body = text[:start], text[start:]
    marker = "    frame_size = (count + 4) * 16"
    body = once(body, marker, """    if get(w, 200) != 9 or get(w, fb + 176) != 30:
        return fail(w, 85)
    frame_size = 128""")
    marker = "    emit4(o, w, frame_size)\n"
    body = once(body, marker, marker + """    mem(o, w, 141, 0, 6, 40)
    mem(o, w, 137, 0, 5, 0 - 8)
""")
    marker = "    mem(o, w, 141, 6, 5, 18446744073709551552)"
    end = body.index("    put(w, record + 40, get(w, 56) - get(w, record + 32))")
    # The private function still returns a full-width pair. TEST RDX
    # skips the two-byte LEAVE/RET when the action is a diagnostic.
    # CLI and the cleared EDX select ordinary stop reporting. LEAVE
    # restores the architectural caller, then SUB aligns the tail jump.
    body = body[:body.index(marker)] + """    mem(o, w, 141, 6, 5, 0 - 48)
    emit(o, w, 232)
    relocation(o, w, 1, f)
    mem(o, w, 139, 0, 5, 0 - 48)
    mem(o, w, 139, 2, 5, 0 - 32)
    emit_bytes(o, w, 13796680, 3)
    emit(o, w, 117)
    emit(o, w, 2)
    emit(o, w, 201)
    emit(o, w, 195)
    emit(o, w, 250)
    emit_bytes(o, w, 53809, 2)
    mem(o, w, 139, 7, 5, 0 - 8)
    emit(o, w, 201)
    emit_bytes(o, w, 15499592, 3)
    emit4(o, w, 8)
    put(w, IMPORT_BASE + 536, get(w, IMPORT_BASE + 536) + 1)
    if get(w, 48) > 0:
        put(w, 680, get(w, 680) + 1)
        emit(o, w, 233)
        relocation(o, w, 5, 3)
""" + body[end:]
    text = (head + body).replace("IMPORT_BASE", imports)
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(halt.pair.vector.ingress, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIAFTW01", SECTION=".hia.7abi", CONTRACT=32, source=source):
        halt.pair.vector.ingress.main()
