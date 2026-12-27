#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a kernel-tlb compiler with a dedicated block-local slot profile."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hia_short_views_overlay import RUN, group_emit

PROFILE = "hepta.hia.program.slot-tlb.v1"
ORIGINAL = "9f4133795f113033bd5fd2ad7ed331989c2aafb7be7ff7fefb0ec53850e3baa6"


def overlay(kernel):
    gen = kernel.gen
    once = kernel.replace_once
    text, words = gen.SOURCE, dict(gen.W)
    assert PROFILE not in words and len(PROFILE) <= 32
    assert not any(f"(w, {i}" in text for i in (752, 760, 768))
    words[PROFILE] = max(words.values()) + 1
    marker = f"        if get(w, 8) == @{kernel.PROFILE}@:\n"
    text = once(text, marker, f"""        put(w, 752, 0)
        if get(w, 8) == @{PROFILE}@:
            put(w, 752, 1)
            put(w, 8, @{kernel.PROFILE}@)
""" + marker)
    # Definitions and all validation metadata retain the original logical
    # names. A block may only use definitions from that same block.
    text = once(text, "    function_start(o, w)\n",
                "    put(w, 760, 0)\n    function_start(o, w)\n")
    text = once(text, "    count = parse_params(s, w, 0)\n",
                "    put(w, 768, 0)\n    count = parse_params(s, w, 0)\n")
    marker = """    if get(w, 48) == 0:
        if v > get(w, fb + 40):
            put(w, fb + 40, v)
"""
    text = once(text, marker, """    if get(w, 752) == 1:
        count = get(w, 768)
        if count == 0:
            put(w, 760, v)
        if v != get(w, 760) + count:
            return fail(w, 38)
        put(w, 768, count + 1)
        v = count
""" + marker)
    old = "0 - 32 - v * 16 + word * 8"
    assert text.count(old) == 2
    text = text.replace(old, "0 - 32 - (v - get(w, 760)) * 16 + word * 8")
    # Transfers are always staged. Both successor arguments and self-call
    # arguments land in slots beginning at zero, regardless of the source
    # block's base. A normal function prologue already has base zero.
    marker = "            v = get(w, bb + 32 + i * 16)\n"
    text = once(text, marker, marker + """            if get(w, 752) == 1:
                v = get(w, 760) + i
""")
    for word in (0, 1):
        text = once(text, f"                        store_var(o, w, i, {word})",
                    f"                        store_var(o, w, get(w, 760) + i, {word})")
    # Reuse existing runs of fixed constants to stay within the unchanged
    # HIA instruction limit. Dynamic operands and relocations are untouched.
    return RUN.sub(group_emit, text), words


def author(root, output):
    sys.path.insert(0, str(root.resolve(strict=True)))
    from tools import qualify_hia_kernel_selfhost_invlpg as kernel
    baseline, _ = kernel.candidate_source()
    if sha256(baseline).hexdigest() != ORIGINAL:
        raise ValueError("unexpected kernel-tlb source")
    document = kernel.gen.document

    def candidate():
        text, words = overlay(kernel)
        with patch.multiple(kernel.gen, SOURCE=text, W=words):
            return document()

    with patch.object(kernel.gen, "document", candidate):
        source, shape = kernel.candidate_source()
    if not source.startswith(kernel.HEADER):
        raise ValueError("unexpected compiler header")
    source = kernel.HEADER.replace(b" selfhost\n", b" selfhost_exec\n") + source[len(kernel.HEADER):]
    output.mkdir()
    for name in ("candidate-seed.hepta", "candidate-self.hepta"):
        (output / name).write_bytes(source)
    return shape


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(author(args.root, args.output))
