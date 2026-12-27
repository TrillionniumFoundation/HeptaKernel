#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Import the captured frame directly using typed, fixed resident views."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_frametail_overlay as tail

PROFILE = "hepta.hia.program.captureview.v1"
COMPILER_PROFILE = "hepta.hia.captureview-cc.v1"
# Frame length, user staging and kernel work. RDI still carries the
# actual live frame pointer, RBP the observed stack after its save.
INPUTS = (160, 6291456, 4096, 4194416, 126864)
# Two writable views supplied on refusal only, in stop ABI order.
FAILURE = (4194416, 512, 4986016, 16)


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = tail.source(gen, byte_author, bridge=bridge)
    if bridge:
        return text, words, mapping, rows
    once = tail.halt.pair.vector.ingress.boot.base.once
    text = once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 32)\n",
                "    if get(w, 200) == 9:\n        emit8(o, w, 34)\n")
    assert "captureview" not in words
    words["captureview"] = max(words.values()) + 1
    start = text.index("def link_read_imports(")
    end = text.index("\ndef ", start + 4)
    marker = "        account_nodes(w, 2)\n"
    fields = ["        expect(s, w, @captureview@)", "        adjacent(w)", "        expect(s, w, 40)"]
    for index, expected in enumerate((*INPUTS, *FAILURE)):
        assert 0 < expected < 1 << 31
        if index:
            fields.append("        expect(s, w, 44)")
        fields.extend((f"        if expect(s, w, 259) != {expected}:", "            return fail(w, 85)"))
    fields.extend(("        expect(s, w, 41)", "        expect(s, w, 10)", "        account_nodes(w, 10)"))
    text = text[:start] + once(text[start:end], marker, marker + "\n".join(fields) + "\n") + text[end:]
    # Do not dereference a second incoming register. Materialize each
    # checked resident value with MOV rax, sign-extended imm32.
    marker = "        mem(o, w, 139, 0, 6, (lane - 1) * 8)\n"
    lanes = ["        value = 0"]
    for index, value in enumerate(INPUTS, 1):
        lanes.extend((f"        if lane == {index}:", f"            value = {value}"))
    lanes.extend((f"        emit_bytes(o, w, {0xc0c748}, 3)", "        emit4(o, w, value)"))
    text = once(text, marker, "\n".join(lanes) + "\n")
    start = text.index("def view_export_wrapper(")
    before, wrapper = text[:start], text[start:]
    wrapper = once(wrapper, "    mem(o, w, 141, 0, 6, 40)\n    mem(o, w, 137, 0, 5, 0 - 8)\n", "")
    wrapper = once(wrapper, "    mem(o, w, 139, 7, 5, 0 - 8)\n", "")
    # The private body's return value in RAX must survive unchanged.
    # After LEAVE and the 8-byte alignment adjustment, push the two
    # failure views below the inherited return word. The target never
    # returns. The normal resume path never allocates these four words.
    marker = "    emit_bytes(o, w, 15499592, 3)\n    emit4(o, w, 8)\n"
    pushes = []
    for value in reversed(FAILURE):
        pushes.extend(("    emit(o, w, 104)", f"    emit4(o, w, {value})"))
    pushes.append(f"    emit_bytes(o, w, {0xe78948}, 3)")
    wrapper = once(wrapper, marker, marker + "\n".join(pushes) + "\n")
    return before + wrapper, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(tail.halt.pair.vector.ingress, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=b"HIACVW01", SECTION=".hia.9abi", CONTRACT=34, source=source):
        tail.halt.pair.vector.ingress.main()
